with Interfaces; use Interfaces;
with Sigillum.AES_GCM;
with Sigillum.ChaCha20_Poly1305;
with Sigillum.ECDSA;
with Sigillum.HKDF;
with Sigillum.HMAC;
with Sigillum.RSA;
with Sigillum.SHA2; use Sigillum.SHA2;
with Sigillum.X25519;
with Sigillum.X509;
use type Sigillum.X509.Key_Kind;
use type Sigillum.X509.Verdict;

package body Sigillum.TLS with SPARK_Mode is

   --  Record content types (RFC 8446, 5.1) and handshake types (4).
   Change_Cipher : constant Byte := 20;
   Alert_Type    : constant Byte := 21;
   Handshake     : constant Byte := 22;
   Application   : constant Byte := 23;

   Server_Hello_Type   : constant Byte := 2;
   Session_Ticket      : constant Byte := 4;
   Encrypted_Ext       : constant Byte := 8;
   Certificate_Type    : constant Byte := 11;
   Certificate_Request : constant Byte := 13;
   Certificate_Verify  : constant Byte := 15;
   Finished_Type       : constant Byte := 20;
   Key_Update          : constant Byte := 24;

   --  SHA-256 ("HelloRetryRequest"): a ServerHello with this random asks again (4.1.3).
   Retry_Random : constant Byte_Array :=
     [16#CF#, 16#21#, 16#AD#, 16#74#, 16#E5#, 16#9A#, 16#61#, 16#11#, 16#BE#, 16#1D#, 16#8C#, 16#02#, 16#1E#, 16#65#,
      16#B8#, 16#91#, 16#C2#, 16#A2#, 16#11#, 16#16#, 16#7A#, 16#BB#, 16#8C#, 16#5E#, 16#07#, 16#9E#, 16#09#, 16#E2#,
      16#C8#, 16#A8#, 16#33#, 16#9C#];

   function Bytes (Text : String) return Byte_Array is
     ([for I in 0 .. Text'Length - 1 => Character'Pos (Text (Text'First + I))]);

   function U16 (N : Natural) return Byte_Array is ([Byte ((N / 256) mod 256), Byte (N mod 256)]);
   function U24 (N : Natural) return Byte_Array is
     ([Byte ((N / 65_536) mod 256), Byte ((N / 256) mod 256), Byte (N mod 256)]);

   function Get_16 (Data : Byte_Array; At_Byte : Natural) return Natural is
     (Natural (Data (At_Byte)) * 256 + Natural (Data (At_Byte + 1)));
   function Get_24 (Data : Byte_Array; At_Byte : Natural) return Natural is
     (Natural (Data (At_Byte)) * 65_536 + Natural (Data (At_Byte + 1)) * 256 + Natural (Data (At_Byte + 2)));

   procedure Fail (S : in out Session; Why : Problem) is
   begin
      if S.Phase_Now /= Failed then
         S.Phase_Now := Failed;
         S.Why := Why;
      end if;
      Wipe (S.Secret);
      Wipe (S.Handshake_Secret);
      Wipe (S.Master_Secret);
      Wipe (S.Client_HS);
      Wipe (S.Server_HS);
      Wipe (S.Reading.Key);
      Wipe (S.Writing.Key);
      Wipe (S.Reading.Secret);
      Wipe (S.Writing.Secret);
   end Fail;

   ------------------------------------------------------------ the key schedule (7.1)

   function Hash_Length (S : Session) return Positive is (Digest_Length (S.Hash));

   --  HKDF-Expand-Label (Secret, Label, Context, Output'Length).
   procedure Expand_Label (Hash : Algorithm; Secret : Byte_Array; Label : String; Context : Byte_Array;
                           Output : out Byte_Array) is
      Full : constant Byte_Array := Bytes ("tls13 " & Label);
      Info : constant Byte_Array := U16 (Output'Length) & [Byte (Full'Length)] & Full
                                    & [Byte (Context'Length)] & Context;
   begin
      HKDF.Expand (Hash, Secret, Info, Output);
   end Expand_Label;

   --  The transcript's hash so far.
   function Transcript_Hash (S : Session) return Byte_Array is
      Copy   : SHA2.Context := S.Transcript;
      Result : Byte_Array (0 .. Hash_Length (S) - 1);
   begin
      Finish (Copy, Result);
      return Result;
   end Transcript_Hash;

   --  Derive-Secret (Secret, Label, the transcript so far).
   function Derive (S : Session; Secret : Byte_Array; Label : String) return Byte_Array is
      Output : Byte_Array (0 .. Hash_Length (S) - 1);
   begin
      Expand_Label (S.Hash, Secret, Label, Transcript_Hash (S), Output);
      return Output;
   end Derive;

   --  Keys for one direction from its traffic secret.
   procedure Set_Keys (Hash : Algorithm; D : in out Direction; Cipher : Cipher_Kind; Secret : Byte_Array) is
      Key_Length : constant Positive := (if Cipher = AES_128 then 16 else 32);
   begin
      D.Cipher := Cipher;
      D.Key := [others => 0];
      Expand_Label (Hash, Secret, "key", [1 .. 0 => 0], D.Key (0 .. Key_Length - 1));
      Expand_Label (Hash, Secret, "iv", [1 .. 0 => 0], D.IV);
      D.Sequence := 0;
      D.Secret := [others => 0];
      D.Secret (0 .. Secret'Length - 1) := Secret;
   end Set_Keys;

   function Cipher_Of (S : Session) return Cipher_Kind is
     (case S.Suite_Code is
         when 16#1301# => AES_128,
         when 16#1302# => AES_256,
         when 16#1303# => ChaCha,
         when others => None);

   ------------------------------------------------------------ records (5)

   function Nonce (D : Direction) return Byte_Array is
      N : Byte_Array (0 .. 11) := D.IV;
   begin
      for I in 0 .. 7 loop
         N (11 - I) := N (11 - I) xor Byte (Shift_Right (D.Sequence, 8 * I) and 16#FF#);
      end loop;
      return N;
   end Nonce;

   function Key_Of (D : Direction) return Byte_Array is
     (if D.Cipher = AES_128 then D.Key (0 .. 15) else D.Key);

   --  One record of Content_Type holding Data, onto Outgoing: sealed once
   --  the writing keys are set.
   procedure Put_Record (S : in out Session; Content_Type : Byte; Data : Byte_Array) is
   begin
      if Data'Length > 16_384 or else S.Out_Size + Data'Length + 5 + 17 > Max_Out then
         Fail (S, Too_Large);
         return;
      end if;
      if S.Writing.Cipher = None then
         S.Outgoing (S.Out_Size .. S.Out_Size + 4) := [Content_Type, 3, 3] & U16 (Data'Length);
         S.Outgoing (S.Out_Size + 5 .. S.Out_Size + 4 + Data'Length) := Data;
         S.Out_Size := S.Out_Size + 5 + Data'Length;
         return;
      end if;
      declare
         Inner  : constant Byte_Array := Data & [Content_Type];
         Header : constant Byte_Array := [Application, 3, 3] & U16 (Inner'Length + 16);
         Cipher : Byte_Array (0 .. Inner'Length - 1);
         Tag    : Byte_Array (0 .. 15);
      begin
         if S.Writing.Cipher = ChaCha then
            ChaCha20_Poly1305.Seal (Key_Of (S.Writing), Nonce (S.Writing), Header, Inner, Cipher, Tag);
         else
            AES_GCM.Seal (Key_Of (S.Writing), Nonce (S.Writing), Header, Inner, Cipher, Tag);
         end if;
         S.Outgoing (S.Out_Size .. S.Out_Size + 4) := Header;
         S.Outgoing (S.Out_Size + 5 .. S.Out_Size + 4 + Cipher'Length) := Cipher;
         S.Outgoing (S.Out_Size + 5 + Cipher'Length .. S.Out_Size + 20 + Cipher'Length) := Tag;
         S.Out_Size := S.Out_Size + 21 + Cipher'Length;
         S.Writing.Sequence := S.Writing.Sequence + 1;
      end;
   end Put_Record;

   --  A handshake message of Kind, to the transcript and onto Outgoing.
   procedure Put_Message (S : in out Session; Kind : Byte; Message_Body : Byte_Array) is
      Message : constant Byte_Array := [Kind] & U24 (Message_Body'Length) & Message_Body;
   begin
      Add (S.Transcript, Message);
      Put_Record (S, Handshake, Message);
   end Put_Message;

   ------------------------------------------------------------ the handshake

   procedure Add_Root (Store : in out Trust_Store; Certificate : Byte_Array; Ok : out Boolean) is
      First : constant Natural := Store.Used + 1;
   begin
      Ok := False;
      if Store.Count = Max_Roots or else Certificate'Length = 0
        or else Certificate'Length > Max_Root_Bytes - Store.Used
      then
         return;
      end if;
      Store.Data (First .. First + Certificate'Length - 1) := Certificate;
      X509.Read (Store.Data, First, First + Certificate'Length - 1, Store.Roots (Store.Count + 1), Ok);
      if Ok then
         Store.Count := Store.Count + 1;
         Store.Used := Store.Used + Certificate'Length;
      end if;
   end Add_Root;

   procedure Begin_Handshake
     (S : in out Session; Host : String; Hello_Random, Session_Id, Secret : Byte_Array; Now : X509.Time)
   is
      Public : Byte_Array (0 .. 31);
      Name   : constant Byte_Array := Bytes (Host);
      Server_Name : constant Byte_Array :=
        U16 (0) & U16 (Name'Length + 5) & U16 (Name'Length + 3) & [0] & U16 (Name'Length) & Name;
      Groups     : constant Byte_Array := U16 (10) & U16 (4) & U16 (2) & U16 (16#001D#);
      Signatures : constant Byte_Array :=
        U16 (13) & U16 (18) & U16 (16)
        & U16 (16#0403#) & U16 (16#0503#) & U16 (16#0804#) & U16 (16#0805#) & U16 (16#0806#)
        & U16 (16#0401#) & U16 (16#0501#) & U16 (16#0601#);
      Versions   : constant Byte_Array := U16 (43) & U16 (3) & [2, 3, 4];
      Protocols  : constant Byte_Array :=
        U16 (16) & U16 (11) & U16 (9) & [8] & Bytes ("http/1.1");
   begin
      S.Phase_Now := Handshaking;
      S.Why := None;
      S.Alert_Got := 0;
      S.Host := [others => ' '];
      S.Host (1 .. Host'Length) := Host;
      S.Host_Length := Host'Length;
      S.Now := Now;
      S.Secret := Secret;
      S.Session_Id := Session_Id;
      S.Step := 0;
      S.Asked_Certificate := False;
      S.Reading := (others => <>);
      S.Writing := (others => <>);
      S.In_Size := 0;
      S.Msg_Size := 0;
      S.Out_Size := 0;
      S.Plain_Size := 0;
      S.Cert_Size := 0;
      X25519.Public_Key (Secret, Public);
      declare
         Key_Share  : constant Byte_Array := U16 (51) & U16 (38) & U16 (36) & U16 (16#001D#) & U16 (32) & Public;
         Extensions : constant Byte_Array := Server_Name & Groups & Signatures & Versions & Key_Share & Protocols;
         Hello_Body : constant Byte_Array :=
           [3, 3] & Hello_Random & [32] & Session_Id
           & U16 (6) & U16 (16#1303#) & U16 (16#1301#) & U16 (16#1302#)
           & [1, 0]
           & U16 (Extensions'Length) & Extensions;
         Message    : constant Byte_Array := [1] & U24 (Hello_Body'Length) & Hello_Body;
      begin
         S.Hello (0 .. Message'Length - 1) := Message;
         S.Hello_Size := Message'Length;
         Put_Record (S, Handshake, Message);
      end;
   end Begin_Handshake;

   --  The ServerHello's extensions, M (P .. Ext_End): whether it chose TLS
   --  1.3 (supported_versions, 43) and its X25519 key (key_share, 51), into
   --  Their. Ok is False when an extension runs past the end.
   procedure Hello_Extensions
     (M : Byte_Array; From, Ext_End : Natural; Their : in out Byte_Array; Version_Ok, Share_Ok, Ok : out Boolean)
   is
      P : Natural := From;
   begin
      Version_Ok := False;
      Share_Ok := False;
      Ok := True;
      while P + 3 <= Ext_End loop
         declare
            Kind : constant Natural := Get_16 (M, P);
            Size : constant Natural := Get_16 (M, P + 2);
         begin
            if P + 3 + Size > Ext_End then
               Ok := False;
               return;
            end if;
            if Kind = 43 then
               Version_Ok := Size = 2 and then Get_16 (M, P + 4) = 16#0304#;
            elsif Kind = 51 then
               Share_Ok := Size = 36 and then Get_16 (M, P + 4) = 16#001D# and then Get_16 (M, P + 6) = 32;
               if Share_Ok then
                  Their := M (P + 8 .. P + 39);
               end if;
            end if;
            P := P + 4 + Size;
         end;
      end loop;
   end Hello_Extensions;

   --  The handshake keys (7.1), from the shared X25519 secret: the
   --  transcript begins with both hellos, and records are read under the
   --  server's handshake key from here on.
   procedure Start_Handshake_Keys (S : in out Session; Server_Hello : Byte_Array; Shared : Byte_Array) is
      L       : constant Positive := Hash_Length (S);
      Zeros   : constant Byte_Array (0 .. L - 1) := [others => 0];
      Early   : constant Byte_Array := HKDF.Extract (S.Hash, [1 .. 0 => 0], Zeros);
      Derived : Byte_Array (0 .. L - 1);
      Empty   : constant Byte_Array := SHA2.Hash (S.Hash, [1 .. 0 => 0]);
   begin
      S.Transcript := Start (S.Hash);
      Add (S.Transcript, S.Hello (0 .. S.Hello_Size - 1));
      Add (S.Transcript, Server_Hello);
      Expand_Label (S.Hash, Early, "derived", Empty, Derived);
      S.Handshake_Secret (0 .. L - 1) := HKDF.Extract (S.Hash, Derived, Shared);
      S.Client_HS (0 .. L - 1) := Derive (S, S.Handshake_Secret (0 .. L - 1), "c hs traffic");
      S.Server_HS (0 .. L - 1) := Derive (S, S.Handshake_Secret (0 .. L - 1), "s hs traffic");
      Set_Keys (S.Hash, S.Reading, Cipher_Of (S), S.Server_HS (0 .. L - 1));
      Wipe (Derived);
   end Start_Handshake_Keys;

   --  ServerHello (4.1.3): the suite, and the server's X25519 key.
   procedure Server_Hello (S : in out Session; Message : Byte_Array) is
      M        : Byte_Array renames Message;
      P        : Natural := M'First + 4;
      Shared   : Byte_Array (0 .. 31);
      Their    : Byte_Array (0 .. 31) := [others => 0];
      Version_Ok, Share_Ok, Ok : Boolean;
   begin
      if M'Length < 4 + 38 or else M (P) /= 3 or else M (P + 1) /= 3 then
         Fail (S, Malformed);
         return;
      end if;
      if M (P + 2 .. P + 33) = Retry_Random then
         Fail (S, Unsupported);   --  it asks for another group: only X25519 is offered
         return;
      end if;
      P := P + 34;
      if M (P) /= 32 or else M'Last < P + 32 + 3 + 2 or else M (P + 1 .. P + 32) /= S.Session_Id then
         Fail (S, Malformed);
         return;
      end if;
      P := P + 33;
      S.Suite_Code := Get_16 (M, P);
      S.Hash := (if S.Suite_Code = 16#1302# then SHA_384 else SHA_256);
      if Cipher_Of (S) = None or else M (P + 2) /= 0 then
         Fail (S, Malformed);
         return;
      end if;
      P := P + 3;
      if P + 2 + Get_16 (M, P) - 1 /= M'Last then
         Fail (S, Malformed);
         return;
      end if;
      Hello_Extensions (M, P + 2, M'Last, Their, Version_Ok, Share_Ok, Ok);
      if not Ok then
         Fail (S, Malformed);
         return;
      elsif not Version_Ok then
         Fail (S, Unsupported);   --  not TLS 1.3
         return;
      elsif not Share_Ok then
         Fail (S, Malformed);
         return;
      end if;
      X25519.Shared (S.Secret, Their, Shared, Ok);
      Wipe (S.Secret);
      if not Ok then
         Fail (S, Malformed);
         return;
      end if;
      --  The transcript's hash is known now, with the suite.
      Start_Handshake_Keys (S, M, Shared);
      Wipe (Shared);
      S.Step := 1;
   end Server_Hello;

   --  What X509.Check's verdict is called here: Ok when it is Trusted.
   procedure Judge_Chain (S : in out Session; Verdict : X509.Verdict; Ok : out Boolean) is
   begin
      Ok := Verdict = X509.Trusted;
      case Verdict is
         when X509.Trusted => null;
         when X509.Wrong_Host => Fail (S, Wrong_Host);
         when X509.Expired | X509.Not_Yet_Valid => Fail (S, Expired);
         when X509.Not_For_Servers | X509.No_Path => Fail (S, Untrusted);
      end case;
   end Judge_Chain;

   --  The certificate list, M (P .. M'Last), copied into S.Certificates and
   --  read into Spans (the first 16; the rest are skipped). P ends past the
   --  list. Ok is False, with S failed, when an entry runs past the end or
   --  the server's own certificate cannot be read.
   procedure Read_Chain
     (S : in out Session; M : Byte_Array; P : in out Natural; Spans : in out X509.Certificates; Count : out Natural;
      Ok : out Boolean)
   is
      Read_Ok : Boolean;
   begin
      Count := 0;
      Ok := False;
      S.Cert_Size := 0;
      while P <= M'Last loop
         if P + 2 > M'Last then
            Fail (S, Malformed);
            return;
         end if;
         declare
            Size  : constant Natural := Get_24 (M, P);
            First : constant Natural := S.Cert_Size;
         begin
            if Size = 0 or else P + 3 + Size + 1 > M'Last then
               Fail (S, Malformed);
               return;
            end if;
            if Count < Spans'Last then
               S.Certificates (First .. First + Size - 1) := M (P + 3 .. P + 2 + Size);
               S.Cert_Size := S.Cert_Size + Size;
               X509.Read (S.Certificates, First, First + Size - 1, Spans (Count + 1), Read_Ok);
               if Read_Ok then
                  Count := Count + 1;
               elsif Count = 0 then
                  Fail (S, Untrusted);   --  its own certificate cannot be read
                  return;
               end if;
            end if;
            P := P + 3 + Size;
            P := P + 2 + Get_16 (M, P);   --  the entry's extensions, unused
         end;
      end loop;
      Ok := True;
   end Read_Chain;

   --  Certificate (4.4.2): the chain, checked against the roots and the host.
   procedure Server_Certificate (S : in out Session; Trust : Trust_Store; Message : Byte_Array) is
      M       : Byte_Array renames Message;
      P       : Natural := M'First + 4;
      Spans   : X509.Certificates (1 .. 16);
      Count   : Natural;
      Ok      : Boolean;
   begin
      if M'Length < 4 + 4 or else M (P) /= 0 then
         Fail (S, Malformed);   --  a context, which only answers a request of ours
         return;
      end if;
      P := P + 1;
      if P + 2 + Get_24 (M, P) /= M'Last then
         Fail (S, Malformed);
         return;
      end if;
      P := P + 3;
      Read_Chain (S, M, P, Spans, Count, Ok);
      if not Ok then
         return;
      end if;
      if Count = 0 then
         Fail (S, Untrusted);
         return;
      end if;
      Judge_Chain (S, X509.Check (S.Certificates (0 .. S.Cert_Size - 1), Spans (1 .. Count),
                                  Trust.Data (1 .. Trust.Used), Trust.Roots (1 .. Trust.Count),
                                  S.Host (1 .. S.Host_Length), S.Now), Ok);
      if not Ok then
         return;
      end if;
      if P /= M'Last + 1 then
         Fail (S, Malformed);
         return;
      end if;
      S.Leaf := Spans (1);
      Add (S.Transcript, M);
      S.Step := 3;
   end Server_Certificate;

   --  CertificateVerify (4.4.3): the server holds its certificate's key.
   procedure Server_Verify (S : in out Session; Message : Byte_Array) is
      M         : Byte_Array renames Message;
      Content   : constant Byte_Array :=
        [1 .. 64 => 16#20#] & Bytes ("TLS 1.3, server CertificateVerify") & [0] & Transcript_Hash (S);
      Scheme    : Natural;
      Size      : Natural;
      Good      : Boolean := False;
      Key       : constant Byte_Array := S.Certificates (S.Leaf.Key_Main.First .. S.Leaf.Key_Main.Last);
   begin
      if M'Length < 8 then
         Fail (S, Malformed);
         return;
      end if;
      Scheme := Get_16 (M, M'First + 4);
      Size := Get_16 (M, M'First + 6);
      if M'First + 7 + Size /= M'Last then
         Fail (S, Malformed);
         return;
      end if;
      declare
         Signature : Byte_Array renames M (M'First + 8 .. M'Last);
         Exponent  : constant Byte_Array :=
           S.Certificates (S.Leaf.Key_Exponent.First .. S.Leaf.Key_Exponent.Last);
      begin
         case Scheme is
            when 16#0403# =>
               Good := S.Leaf.Key = X509.EC_P256
                 and then ECDSA.Verify (ECDSA.P_256, Key, SHA_256, Content, Signature);
            when 16#0503# =>
               Good := S.Leaf.Key = X509.EC_P384
                 and then ECDSA.Verify (ECDSA.P_384, Key, SHA_384, Content, Signature);
            when 16#0804# | 16#0805# | 16#0806# =>
               Good := S.Leaf.Key = X509.RSA_Key
                 and then RSA.Verify (Key, Exponent, RSA.PSS,
                                      (case Scheme is when 16#0804# => SHA_256, when 16#0805# => SHA_384,
                                                      when others => SHA_512),
                                      Content, Signature);
            when others =>
               Good := False;   --  PKCS #1 v1.5 is for certificates only, never here (4.2.3)
         end case;
      end;
      if not Good then
         Fail (S, Bad_Signature);
         return;
      end if;
      Add (S.Transcript, M);
      S.Step := 4;
   end Server_Verify;

   --  The server's Finished (4.4.4); then ours, and the application keys.
   procedure Server_Finished (S : in out Session; Message : Byte_Array) is
      L        : constant Positive := Hash_Length (S);
      Key      : Byte_Array (0 .. L - 1);
      Expected : Byte_Array (0 .. L - 1);
      M        : Byte_Array renames Message;
   begin
      Expand_Label (S.Hash, S.Server_HS (0 .. L - 1), "finished", [1 .. 0 => 0], Key);
      Expected := HMAC.MAC (S.Hash, Key, Transcript_Hash (S));
      if M'Length /= 4 + L or else not Same (Expected, M (M'First + 4 .. M'Last)) then
         Fail (S, Bad_Finished);
         return;
      end if;
      Add (S.Transcript, M);

      declare
         Zeros    : constant Byte_Array (0 .. L - 1) := [others => 0];
         Empty    : constant Byte_Array := SHA2.Hash (S.Hash, [1 .. 0 => 0]);
         Derived  : Byte_Array (0 .. L - 1);
         Client_AP, Server_AP : Byte_Array (0 .. L - 1);
      begin
         Expand_Label (S.Hash, S.Handshake_Secret (0 .. L - 1), "derived", Empty, Derived);
         S.Master_Secret (0 .. L - 1) := HKDF.Extract (S.Hash, Derived, Zeros);
         Client_AP := Derive (S, S.Master_Secret (0 .. L - 1), "c ap traffic");
         Server_AP := Derive (S, S.Master_Secret (0 .. L - 1), "s ap traffic");

         --  Ours: a change_cipher_spec for middleboxes (D.4), our empty
         --  certificate if one was asked for, and Finished, under the
         --  handshake keys.
         Put_Record (S, Change_Cipher, [0 => 1]);
         Set_Keys (S.Hash, S.Writing, Cipher_Of (S), S.Client_HS (0 .. L - 1));
         if S.Asked_Certificate then
            Put_Message (S, Certificate_Type, [0, 0, 0, 0]);
         end if;
         Expand_Label (S.Hash, S.Client_HS (0 .. L - 1), "finished", [1 .. 0 => 0], Key);
         Put_Message (S, Finished_Type, HMAC.MAC (S.Hash, Key, Transcript_Hash (S)));

         Set_Keys (S.Hash, S.Writing, Cipher_Of (S), Client_AP);
         Set_Keys (S.Hash, S.Reading, Cipher_Of (S), Server_AP);
         Wipe (Client_AP);
         Wipe (Server_AP);
         Wipe (Derived);
      end;
      Wipe (Key);
      Wipe (S.Handshake_Secret);
      Wipe (S.Client_HS);
      Wipe (S.Server_HS);
      if S.Phase_Now = Handshaking then
         S.Phase_Now := Open;
      end if;
      S.Step := 5;
   end Server_Finished;

   --  A traffic secret's next generation (7.2).
   procedure Next_Generation (Hash : Algorithm; D : in out Direction) is
      L      : constant Positive := Digest_Length (Hash);
      Secret : Byte_Array (0 .. L - 1);
   begin
      Expand_Label (Hash, D.Secret (0 .. L - 1), "traffic upd", [1 .. 0 => 0], Secret);
      Set_Keys (Hash, D, D.Cipher, Secret);
      Wipe (Secret);
   end Next_Generation;

   procedure Handle_Message (S : in out Session; Trust : Trust_Store; Message : Byte_Array) is
      Kind : constant Byte := Message (Message'First);
   begin
      case S.Step is
         when 0 =>
            if Kind = Server_Hello_Type then
               Server_Hello (S, Message);
            else
               Fail (S, Malformed);
            end if;
         when 1 =>
            if Kind = Encrypted_Ext then
               Add (S.Transcript, Message);
               S.Step := 2;
            else
               Fail (S, Malformed);
            end if;
         when 2 =>
            if Kind = Certificate_Request and then not S.Asked_Certificate then
               S.Asked_Certificate := True;
               Add (S.Transcript, Message);
            elsif Kind = Certificate_Type then
               Server_Certificate (S, Trust, Message);
            else
               Fail (S, Malformed);
            end if;
         when 3 =>
            if Kind = Certificate_Verify then
               Server_Verify (S, Message);
            else
               Fail (S, Malformed);
            end if;
         when 4 =>
            if Kind = Finished_Type then
               Server_Finished (S, Message);
            else
               Fail (S, Malformed);
            end if;
         when others =>
            if Kind = Session_Ticket then
               null;   --  no resumption: tickets are not kept
            elsif Kind = Key_Update and then Message'Length = 5 and then Message (Message'Last) <= 1 then
               Next_Generation (S.Hash, S.Reading);
               if Message (Message'Last) = 1 then
                  Put_Record (S, Handshake, [Key_Update, 0, 0, 1, 0]);
                  Next_Generation (S.Hash, S.Writing);
               end if;
            else
               Fail (S, Malformed);
            end if;
      end case;
   end Handle_Message;

   --  Handshake bytes: whole messages are handled, the rest kept.
   procedure Handshake_Bytes (S : in out Session; Trust : Trust_Store; Data : Byte_Array) is
      Start : Natural := 0;
   begin
      if Data'Length > S.Messages'Length - S.Msg_Size then
         Fail (S, Too_Large);
         return;
      end if;
      S.Messages (S.Msg_Size .. S.Msg_Size + Data'Length - 1) := Data;
      S.Msg_Size := S.Msg_Size + Data'Length;
      while S.Phase_Now in Handshaking | Open and then S.Msg_Size - Start >= 4 loop
         declare
            Size : constant Natural := Get_24 (S.Messages, Start + 1);
         begin
            if Size > Max_Handshake - 4 then
               Fail (S, Too_Large);
               return;
            end if;
            exit when S.Msg_Size - Start < 4 + Size;
            declare
               Step : constant Natural := S.Step;
            begin
               declare
                  Message : constant Byte_Array := S.Messages (Start .. Start + 3 + Size);
               begin
                  Handle_Message (S, Trust, Message);
               end;
               Start := Start + 4 + Size;
               --  A change of keys must fall at the end of a record (5.1).
               if (S.Step /= Step and then S.Step in 1 | 5 and then Step in 0 | 4)
                 and then S.Msg_Size /= Start
               then
                  Fail (S, Malformed);
               end if;
            end;
         end;
      end loop;
      S.Messages (0 .. S.Msg_Size - Start - 1) := S.Messages (Start .. S.Msg_Size - 1);
      S.Msg_Size := S.Msg_Size - Start;
   end Handshake_Bytes;

   --  A record before the server's keys are in use: handshake messages, or
   --  an alert in the clear.
   procedure Plain_Record (S : in out Session; Trust : Trust_Store; Kind : Byte; Fragment : Byte_Array) is
   begin
      if Kind = Handshake then
         Handshake_Bytes (S, Trust, Fragment);
      elsif Kind = Alert_Type and then Fragment'Length = 2 then
         S.Alert_Got := Fragment (Fragment'First + 1);
         Fail (S, Alert);
      else
         Fail (S, Malformed);
      end if;
   end Plain_Record;

   --  An encrypted record (5.2) opened into Inner under the reading key;
   --  the sequence number moves on only when it opens.
   procedure Open_Record (S : in out Session; Size : Natural; Inner : out Byte_Array; Ok : out Boolean) is
      Header   : constant Byte_Array := S.Incoming (0 .. 4);
      Fragment : Byte_Array renames S.Incoming (5 .. 4 + Size);
   begin
      if S.Reading.Cipher = ChaCha then
         ChaCha20_Poly1305.Open (Key_Of (S.Reading), Nonce (S.Reading), Header, Fragment (5 .. Size - 12),
                                 Fragment (Size - 11 .. Size + 4), Inner, Ok);
      else
         AES_GCM.Open (Key_Of (S.Reading), Nonce (S.Reading), Header, Fragment (5 .. Size - 12),
                       Fragment (Size - 11 .. Size + 4), Inner, Ok);
      end if;
      if Ok then
         S.Reading.Sequence := S.Reading.Sequence + 1;
      end if;
   end Open_Record;

   --  What an opened record holds, by its inner content type: handshake
   --  messages, application data kept for Read, or an alert.
   procedure Inner_Content (S : in out Session; Trust : Trust_Store; Kind : Byte; Content : Byte_Array) is
   begin
      case Kind is
         when Handshake =>
            Handshake_Bytes (S, Trust, Content);
         when Application =>
            if S.Phase_Now /= Open or else Content'Length > S.Plain'Length - S.Plain_Size then
               Fail (S, Malformed);
               return;
            end if;
            S.Plain (S.Plain_Size .. S.Plain_Size + Content'Length - 1) := Content;
            S.Plain_Size := S.Plain_Size + Content'Length;
         when Alert_Type =>
            if Content'Length /= 2 then
               Fail (S, Malformed);
            elsif Content (Content'First + 1) = 0 then
               S.Phase_Now := Closed;   --  close_notify
            else
               S.Alert_Got := Content (Content'First + 1);
               Fail (S, Alert);
            end if;
         when others =>
            Fail (S, Malformed);
      end case;
   end Inner_Content;

   --  One whole record at Incoming (0 ..): a change_cipher_spec (ignored), a
   --  record in the clear, or one encrypted.
   procedure Handle_Record (S : in out Session; Trust : Trust_Store; Kind : Byte; Size : Natural) is
      Fragment : Byte_Array renames S.Incoming (5 .. 4 + Size);
   begin
      if Kind = Change_Cipher then
         if S.Phase_Now /= Handshaking or else Size /= 1 or else Fragment (5) /= 1 then
            Fail (S, Malformed);
         end if;
         return;   --  for middleboxes only, ignored (5)
      end if;
      if S.Reading.Cipher = None then
         declare
            Copy : constant Byte_Array := Fragment;   --  S and a part of S cannot both be passed
         begin
            Plain_Record (S, Trust, Kind, Copy);
         end;
         return;
      end if;
      if Kind /= Application or else Size < 17 then
         Fail (S, Malformed);
         return;
      end if;
      declare
         Inner : Byte_Array (0 .. Size - 17);
         Ok    : Boolean;
         Last  : Integer;
      begin
         Open_Record (S, Size, Inner, Ok);
         if not Ok then
            Fail (S, Bad_Record);
            return;
         end if;
         --  The content type is the last byte that is not padding.
         Last := Inner'Last;
         while Last >= 0 and then Inner (Last) = 0 loop
            Last := Last - 1;
         end loop;
         if Last < 0 then
            Fail (S, Malformed);
         else
            Inner_Content (S, Trust, Inner (Last), Inner (0 .. Last - 1));
         end if;
         Wipe (Inner);   --  on every path, refused or not
      end;
   end Handle_Record;

   procedure Receive (S : in out Session; Trust : Trust_Store; Data : Byte_Array; Used : out Natural) is
   begin
      Used := 0;
      while Used < Data'Length and then S.Phase_Now in Handshaking | Open loop
         --  Room for one more record's application data, or wait for Read.
         exit when S.Plain'Length - S.Plain_Size < Max_Record;
         declare
            Wanted : Natural;
         begin
            if S.In_Size < 5 then
               Wanted := 5 - S.In_Size;
            else
               declare
                  Size : constant Natural := Get_16 (S.Incoming, 3);
               begin
                  if Size > Max_Record then
                     Fail (S, Too_Large);
                     return;
                  end if;
                  Wanted := 5 + Size - S.In_Size;
               end;
            end if;
            declare
               N : constant Natural := Natural'Min (Wanted, Data'Length - Used);
            begin
               S.Incoming (S.In_Size .. S.In_Size + N - 1) := Data (Data'First + Used .. Data'First + Used + N - 1);
               S.In_Size := S.In_Size + N;
               Used := Used + N;
            end;
            if S.In_Size >= 5 and then S.In_Size = 5 + Get_16 (S.Incoming, 3) then
               Handle_Record (S, Trust, S.Incoming (0), Get_16 (S.Incoming, 3));
               S.In_Size := 0;
            end if;
         end;
      end loop;
      if S.Phase_Now in Closed | Failed then
         Used := Data'Length;   --  nothing more will be read
      end if;
   end Receive;

   procedure Take (S : in out Session; Buffer : out Byte_Array; Length : out Natural) is
   begin
      Buffer := [others => 0];
      Length := Natural'Min (Buffer'Length, S.Out_Size);
      Buffer (Buffer'First .. Buffer'First + Length - 1) := S.Outgoing (0 .. Length - 1);
      S.Outgoing (0 .. S.Out_Size - Length - 1) := S.Outgoing (Length .. S.Out_Size - 1);
      S.Out_Size := S.Out_Size - Length;
   end Take;

   procedure Send (S : in out Session; Data : Byte_Array; Ok : out Boolean) is
      Done : Natural := 0;
   begin
      Ok := S.Phase_Now = Open;
      while Ok and then Done < Data'Length loop
         declare
            N : constant Natural := Natural'Min (16_384, Data'Length - Done);
         begin
            if S.Out_Size + N + 22 > Max_Out then
               Ok := False;   --  Take what is pending first
               return;
            end if;
            Put_Record (S, Application, Data (Data'First + Done .. Data'First + Done + N - 1));
            Done := Done + N;
         end;
      end loop;
   end Send;

   procedure Read (S : in out Session; Buffer : out Byte_Array; Length : out Natural) is
   begin
      Buffer := [others => 0];
      Length := Natural'Min (Buffer'Length, S.Plain_Size);
      Buffer (Buffer'First .. Buffer'First + Length - 1) := S.Plain (0 .. Length - 1);
      S.Plain (0 .. S.Plain_Size - Length - 1) := S.Plain (Length .. S.Plain_Size - 1);
      S.Plain_Size := S.Plain_Size - Length;
   end Read;

   procedure Close (S : in out Session) is
   begin
      if S.Phase_Now = Open then
         Put_Record (S, Alert_Type, [1, 0]);   --  warning, close_notify
         S.Phase_Now := Closed;
      end if;
   end Close;

end Sigillum.TLS;
