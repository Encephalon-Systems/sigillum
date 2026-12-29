--  Sigillum's answers against published examples (the RFCs' own) and
--  against tests/data/hashes.txt, written by tools/vectors.py from
--  Python's hashlib, hmac and the cryptography package.
--
--  Run from the repository's top folder: bin/tests-contracts-*/test_sigillum
with Ada.Command_Line;      use Ada.Command_Line;
with Ada.Strings.Fixed;     use Ada.Strings.Fixed;
with Ada.Strings.Maps.Constants;
with Ada.Strings.Unbounded; use Ada.Strings.Unbounded;
with Ada.Text_IO;           use Ada.Text_IO;
with Sigillum;              use Sigillum;
with Sigillum.SHA2;         use Sigillum.SHA2;
with Sigillum.HMAC;
with Sigillum.HKDF;
with Sigillum.ChaCha20;
with Sigillum.Poly1305;
with Sigillum.ChaCha20_Poly1305;
with Sigillum.X25519;
with Sigillum.AES;
with Sigillum.AES_GCM;
with Sigillum.RSA;
with Sigillum.ECDSA;
with Sigillum.X509;
use type Sigillum.X509.Signature_Kind;
use type Sigillum.X509.Key_Kind;
with Sigillum.PEM;
with Ada.Directories;
with Interfaces;

procedure Test_Sigillum is
   Passed, Failed : Natural := 0;

   procedure Check (Right : Boolean; What : String) is
   begin
      if Right then
         Passed := Passed + 1;
      else
         Failed := Failed + 1;
         Put_Line ("FAILED: " & What);
      end if;
   end Check;

   function Hex (Text : String) return Byte_Array is
      function Digit (C : Character) return Byte is
        (case C is
            when '0' .. '9' => Character'Pos (C) - Character'Pos ('0'),
            when 'a' .. 'f' => Character'Pos (C) - Character'Pos ('a') + 10,
            when 'A' .. 'F' => Character'Pos (C) - Character'Pos ('A') + 10,
            when others => raise Constraint_Error with "not hex: " & C);
      Result : Byte_Array (0 .. Text'Length / 2 - 1);
   begin
      if Text = "-" then
         return Result (1 .. 0);
      end if;
      for I in Result'Range loop
         Result (I) := Digit (Text (Text'First + 2 * I)) * 16 + Digit (Text (Text'First + 2 * I + 1));
      end loop;
      return Result;
   end Hex;

   function Bytes (Text : String) return Byte_Array is
      Result : Byte_Array (0 .. Text'Length - 1);
   begin
      for I in Result'Range loop
         Result (I) := Character'Pos (Text (Text'First + I));
      end loop;
      return Result;
   end Bytes;

   Steps : constant array (1 .. 8) of Positive := [1, 3, 63, 64, 65, 127, 128, 129];

   function Kind_Of (Name : String) return Algorithm is
     (if Name = "sha256" then SHA_256 elsif Name = "sha384" then SHA_384 else SHA_512);

   --  The hash of Data fed in pieces of Step bytes.
   function In_Pieces (Kind : Algorithm; Data : Byte_Array; Step : Positive) return Byte_Array is
      C      : Context := Start (Kind);
      At_Now : Natural := Data'First;
      Result : Byte_Array (0 .. Digest_Length (Kind) - 1);
   begin
      while At_Now <= Data'Last loop
         Add (C, Data (At_Now .. Natural'Min (Data'Last, At_Now + Step - 1)));
         At_Now := At_Now + Step;
      end loop;
      Finish (C, Result);
      return Result;
   end In_Pieces;

   --  A sealed message, opened; then each with one bit changed, refused.
   generic
      with procedure Seal (Key, Nonce, Associated, Plain : Byte_Array; Cipher, Tag : out Byte_Array);
      with procedure Open (Key, Nonce, Associated, Cipher, Tag : Byte_Array; Plain : out Byte_Array;
                           Ok : out Boolean);
   procedure Sealed_With (Key, Nonce, Associated, Plain : Byte_Array; Here : String);

   procedure Sealed_With (Key, Nonce, Associated, Plain : Byte_Array; Here : String) is
      package AEAD is
         procedure Seal (Key, Nonce, Associated, Plain : Byte_Array; Cipher, Tag : out Byte_Array)
           renames Sealed_With.Seal;
         procedure Open (Key, Nonce, Associated, Cipher, Tag : Byte_Array; Plain : out Byte_Array;
                         Ok : out Boolean) renames Sealed_With.Open;
      end AEAD;
      Cipher : Byte_Array (0 .. Plain'Length - 1);
      Tag    : Byte_Array (0 .. 15);
      Back   : Byte_Array (0 .. Plain'Length - 1);
      Ok     : Boolean;
   begin
      AEAD.Seal (Key, Nonce, Associated, Plain, Cipher, Tag);
      AEAD.Open (Key, Nonce, Associated, Cipher, Tag, Back, Ok);
      Check (Ok and then Back = Plain, Here & " opens");
      declare
         Bad_Tag : Byte_Array := Tag;
      begin
         Bad_Tag (Bad_Tag'Last) := Bad_Tag (Bad_Tag'Last) xor 16#80#;
         AEAD.Open (Key, Nonce, Associated, Cipher, Bad_Tag, Back, Ok);
         Check (not Ok and then (for all B of Back => B = 0), Here & " refuses a changed tag");
      end;
      if Cipher'Length > 0 then
         declare
            Bad : Byte_Array := Cipher;
         begin
            Bad (Bad'First + Bad'Length / 2) := Bad (Bad'First + Bad'Length / 2) xor 1;
            AEAD.Open (Key, Nonce, Associated, Bad, Tag, Back, Ok);
            Check (not Ok, Here & " refuses a changed cipher text");
         end;
      end if;
      if Associated'Length > 0 then
         declare
            Bad : Byte_Array := Associated;
         begin
            Bad (Bad'First) := Bad (Bad'First) xor 4;
            AEAD.Open (Key, Nonce, Bad, Cipher, Tag, Back, Ok);
            Check (not Ok, Here & " refuses changed associated data");
         end;
      end if;
   end Sealed_With;

   procedure Sealed is new Sealed_With (ChaCha20_Poly1305.Seal, ChaCha20_Poly1305.Open);
   procedure Sealed_GCM is new Sealed_With (AES_GCM.Seal, AES_GCM.Open);

   procedure Published is
      Million : constant Byte_Array (1 .. 1_000_000) := [others => Character'Pos ('a')];
   begin
      --  FIPS 180-4's examples (NIST's "Example Algorithm" sheets).
      Check (Hash (SHA_256, Bytes ("abc"))
             = Hex ("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"), "SHA-256 abc");
      Check (Hash (SHA_256, Bytes ("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"))
             = Hex ("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"), "SHA-256 two blocks");
      Check (Hash (SHA_256, Million)
             = Hex ("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"), "SHA-256 a million a");
      Check (Hash (SHA_384, Bytes ("abc"))
             = Hex ("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed"
                    & "8086072ba1e7cc2358baeca134c825a7"), "SHA-384 abc");
      Check (Hash (SHA_512, Bytes ("abc"))
             = Hex ("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                    & "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"), "SHA-512 abc");
      --  RFC 4231, test case 2.
      Check (HMAC.MAC (SHA_256, Bytes ("Jefe"), Bytes ("what do ya want for nothing?"))
             = Hex ("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"), "HMAC-SHA-256 Jefe");
      --  RFC 5869, test case 1.
      declare
         Key : constant Byte_Array :=
           HKDF.Extract (SHA_256, Hex ("000102030405060708090a0b0c"), [0 .. 21 => 16#0B#]);
         Okm : Byte_Array (1 .. 42);
      begin
         Check (Key = Hex ("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"), "HKDF extract");
         HKDF.Expand (SHA_256, Key, Hex ("f0f1f2f3f4f5f6f7f8f9"), Okm);
         Check (Okm = Hex ("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
                "HKDF expand");
      end;
      --  RFC 8439, 2.8.2.
      declare
         Plain : constant Byte_Array := Bytes ("Ladies and Gentlemen of the class of '99: If I could offer you only"
                                              & " one tip for the future, sunscreen would be it.");
         Key   : constant Byte_Array := [for I in 0 .. 31 => Byte (16#80# + I)];
         Nonce : constant Byte_Array := Hex ("070000004041424344454647");
         AAD   : constant Byte_Array := Hex ("50515253c0c1c2c3c4c5c6c7");
         Out_C : Byte_Array (Plain'Range);
         Tag   : Byte_Array (0 .. 15);
      begin
         ChaCha20_Poly1305.Seal (Key, Nonce, AAD, Plain, Out_C, Tag);
         Check (Tag = Hex ("1ae10b594f09e26a7e902ecbd0600691"), "ChaCha20-Poly1305 tag (RFC 8439)");
         Check (Out_C (Out_C'First .. Out_C'First + 15) = Hex ("d31a8d34648e60db7b86afbc53ef7ec2"),
                "ChaCha20-Poly1305 cipher text (RFC 8439)");
         Sealed (Key, Nonce, AAD, Plain, "RFC 8439's message");
      end;
      --  RFC 7748, 5.2: one multiplication, then the function iterated.
      declare
         R    : Byte_Array (0 .. 31);
         K, U : Byte_Array (0 .. 31) := [0 => 9, others => 0];
      begin
         X25519.Multiply (Hex ("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4"),
                          Hex ("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c"), R);
         Check (R = Hex ("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"), "X25519 (RFC 7748)");
         for I in 1 .. 1000 loop
            X25519.Multiply (K, U, R);
            U := K;
            K := R;
            if I = 1 then
               Check (K = Hex ("422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"),
                      "X25519 iterated once (RFC 7748)");
            end if;
         end loop;
         Check (K = Hex ("684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"),
                "X25519 iterated 1000 times (RFC 7748)");
      end;
      --  RFC 7748, 6.1: Alice and Bob agree.
      declare
         Alice     : constant Byte_Array := Hex ("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
         Bob       : constant Byte_Array := Hex ("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
         A_Pub     : Byte_Array (0 .. 31);
         B_Pub     : Byte_Array (0 .. 31);
         S1, S2    : Byte_Array (0 .. 31);
         Ok1, Ok2  : Boolean;
      begin
         X25519.Public_Key (Alice, A_Pub);
         X25519.Public_Key (Bob, B_Pub);
         Check (A_Pub = Hex ("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"), "Alice's key");
         Check (B_Pub = Hex ("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"), "Bob's key");
         X25519.Shared (Alice, B_Pub, S1, Ok1);
         X25519.Shared (Bob, A_Pub, S2, Ok2);
         Check (Ok1 and then Ok2 and then S1 = S2
                and then S1 = Hex ("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"),
                "Alice and Bob share a secret");
      end;
      --  FIPS 197, appendix C.1 and C.3.
      declare
         Schedule : AES.Key_Schedule;
         Output   : Byte_Array (0 .. 15);
      begin
         AES.Expand (Hex ("000102030405060708090a0b0c0d0e0f"), Schedule);
         AES.Encrypt (Schedule, Hex ("00112233445566778899aabbccddeeff"), Output);
         Check (Output = Hex ("69c4e0d86a7b0430d8cdb78070b4c55a"), "AES-128 (FIPS 197)");
         AES.Expand (Hex ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"), Schedule);
         AES.Encrypt (Schedule, Hex ("00112233445566778899aabbccddeeff"), Output);
         Check (Output = Hex ("8ea2b7ca516745bfeafc49904b496089"), "AES-256 (FIPS 197)");
      end;
      Check (Same (Hex ("00ff"), Hex ("00ff")) and then not Same (Hex ("00ff"), Hex ("00fe"))
             and then not Same (Hex ("00"), Hex ("0000")) and then Same (Hex ("-"), Hex ("-")),
             "Same compares bytes and lengths");
   end Published;

   --  Every line of a reference file.
   procedure Referenced (Name : String) is
      F     : File_Type;
      Lines : Natural := 0;
   begin
      Open (F, In_File, Name);
      while not End_Of_File (F) loop
         declare
            Line   : constant String := Get_Line (F);
            Fields : array (1 .. 64) of Unbounded_String;
            Count  : Natural := 0;
            From   : Positive := Line'First;
         begin
            Lines := Lines + 1;
            while From <= Line'Last loop
               declare
                  Space : constant Natural := Index (Line (From .. Line'Last), " ");
                  Upto  : constant Natural := (if Space = 0 then Line'Last else Space - 1);
               begin
                  Count := Count + 1;
                  Fields (Count) := To_Unbounded_String (Line (From .. Upto));
                  From := Upto + 2;
               end;
            end loop;
            declare
               function F_Of (I : Positive) return String is (To_String (Fields (I)));
               Kind : constant Algorithm := (if Count >= 2 then Kind_Of (F_Of (2)) else SHA_256);
               Here : constant String := Name & ":" & Lines'Image & " " & F_Of (1) & " " & F_Of (2);
            begin
               if F_Of (1) = "hash" then
                  declare
                     M : constant Byte_Array := Hex (F_Of (3));
                     W : constant Byte_Array := Hex (F_Of (4));
                  begin
                     Check (Hash (Kind, M) = W, Here & Natural'Image (M'Length) & " bytes");
                     if M'Length mod 17 = 0 or else M'Length > 500 then
                        for Step of Steps loop
                           Check (In_Pieces (Kind, M, Step) = W, Here & " in pieces of" & Step'Image);
                        end loop;
                     end if;
                  end;
               elsif F_Of (1) = "hmac" then
                  Check (HMAC.MAC (Kind, Hex (F_Of (3)), Hex (F_Of (4))) = Hex (F_Of (5)), Here);
               elsif F_Of (1) = "hkdf" then
                  declare
                     Output : Byte_Array (1 .. Natural'Value (F_Of (6)));
                  begin
                     HKDF.Expand (Kind, HKDF.Extract (Kind, Hex (F_Of (3)), Hex (F_Of (4))), Hex (F_Of (5)), Output);
                     Check (Output = Hex (F_Of (7)), Here);
                  end;
               elsif F_Of (1) = "chacha" then
                  declare
                     Input  : constant Byte_Array := Hex (F_Of (5));
                     Output : Byte_Array (Input'Range);
                  begin
                     ChaCha20.Crypt (Hex (F_Of (2)), Hex (F_Of (3)), Interfaces.Unsigned_32'Value (F_Of (4)),
                                     Input, Output);
                     Check (Output = Hex (F_Of (6)), Here & Natural'Image (Input'Length) & " bytes");
                  end;
               elsif F_Of (1) = "poly" then
                  Check (Poly1305.MAC (Hex (F_Of (2)), Hex (F_Of (3))) = Hex (F_Of (4)), Here);
               elsif F_Of (1) = "aead" then
                  declare
                     Plain  : constant Byte_Array := Hex (F_Of (5));
                     Cipher : Byte_Array (Plain'Range);
                     Tag    : Byte_Array (0 .. 15);
                  begin
                     ChaCha20_Poly1305.Seal (Hex (F_Of (2)), Hex (F_Of (3)), Hex (F_Of (4)), Plain, Cipher, Tag);
                     Check (Cipher = Hex (F_Of (6)) and then Tag = Hex (F_Of (7)), Here);
                     Sealed (Hex (F_Of (2)), Hex (F_Of (3)), Hex (F_Of (4)), Plain, Here);
                  end;
               elsif F_Of (1) = "aes" then
                  declare
                     Schedule : AES.Key_Schedule;
                     Output   : Byte_Array (0 .. 15);
                  begin
                     AES.Expand (Hex (F_Of (2)), Schedule);
                     AES.Encrypt (Schedule, Hex (F_Of (3)), Output);
                     Check (Output = Hex (F_Of (4)), Here & Natural'Image (8 * Hex (F_Of (2))'Length) & "-bit key");
                  end;
               elsif F_Of (1) = "gcm" then
                  declare
                     Plain  : constant Byte_Array := Hex (F_Of (5));
                     Cipher : Byte_Array (Plain'Range);
                     Tag    : Byte_Array (0 .. 15);
                  begin
                     AES_GCM.Seal (Hex (F_Of (2)), Hex (F_Of (3)), Hex (F_Of (4)), Plain, Cipher, Tag);
                     Check (Cipher = Hex (F_Of (6)) and then Tag = Hex (F_Of (7)), Here);
                     Sealed_GCM (Hex (F_Of (2)), Hex (F_Of (3)), Hex (F_Of (4)), Plain, Here);
                  end;
               elsif F_Of (1) = "rsa" then
                  declare
                     N      : constant Byte_Array := Hex (F_Of (2));
                     E      : constant Byte_Array := Hex (F_Of (3));
                     Scheme : constant RSA.Scheme := (if F_Of (4) = "pss" then RSA.PSS else RSA.PKCS1);
                     Other  : constant RSA.Scheme := (if F_Of (4) = "pss" then RSA.PKCS1 else RSA.PSS);
                     M      : constant Byte_Array := Hex (F_Of (6));
                     Sig    : constant Byte_Array := Hex (F_Of (7));
                     Bad    : Byte_Array := Sig;
                  begin
                     Check (RSA.Verify (N, E, Scheme, Kind_Of (F_Of (5)), M, Sig), Here & " " & F_Of (4) & " holds");
                     Bad (Bad'Last - 3) := Bad (Bad'Last - 3) xor 16#10#;
                     Check (not RSA.Verify (N, E, Scheme, Kind_Of (F_Of (5)), M, Bad), Here & " a changed signature");
                     Check (not RSA.Verify (N, E, Scheme, Kind_Of (F_Of (5)), M & [0 => 1], Sig),
                            Here & " another message");
                     Check (not RSA.Verify (N, E, Other, Kind_Of (F_Of (5)), M, Sig), Here & " the other scheme");
                     Check (not RSA.Verify (N, E, Scheme, (if F_Of (5) = "sha256" then SHA_384 else SHA_256), M, Sig),
                            Here & " another hash");
                  end;
               elsif F_Of (1) = "ecdsa" then
                  declare
                     On    : constant ECDSA.Curve := (if F_Of (2) = "p256" then ECDSA.P_256 else ECDSA.P_384);
                     Other : constant ECDSA.Curve := (if F_Of (2) = "p256" then ECDSA.P_384 else ECDSA.P_256);
                     Key   : constant Byte_Array := Hex (F_Of (3));
                     Alg   : constant Algorithm := Kind_Of (F_Of (4));
                     M     : constant Byte_Array := Hex (F_Of (5));
                     Sig   : constant Byte_Array := Hex (F_Of (6));
                     Bad   : Byte_Array := Sig;
                     Off   : Byte_Array := Key;
                  begin
                     Check (ECDSA.Verify (On, Key, Alg, M, Sig), Here & " holds");
                     Bad (Bad'Last) := Bad (Bad'Last) xor 1;
                     Check (not ECDSA.Verify (On, Key, Alg, M, Bad), Here & " a changed signature");
                     Check (not ECDSA.Verify (On, Key, Alg, M & [0 => 0], Sig), Here & " another message");
                     Check (not ECDSA.Verify (Other, Key, Alg, M, Sig), Here & " the other curve");
                     Off (Off'Last) := Off (Off'Last) xor 1;
                     Check (not ECDSA.Verify (On, Off, Alg, M, Sig), Here & " a key off the curve");
                     --  r with a needless zero in front: the same number, not DER.
                     declare
                        R_Length : constant Natural := Natural (Sig (Sig'First + 3));
                        Padded   : constant Byte_Array :=
                          [Sig (Sig'First), Sig (Sig'First + 1) + 1, 16#02#, Byte (R_Length + 1), 0]
                          & Sig (Sig'First + 4 .. Sig'Last);
                     begin
                        Check (not ECDSA.Verify (On, Key, Alg, M, Padded), Here & " r padded with a zero");
                     end;
                  end;
               elsif F_Of (1) = "chain" then
                  declare
                     In_Chain : constant Natural := Natural'Value (F_Of (5));
                     In_Roots : constant Natural := Natural'Value (F_Of (6 + In_Chain));

                     --  Fields First .. First + Count - 1, read as certificates
                     --  lying one after another in one buffer.
                     function Buffer (First, Count : Natural) return Byte_Array is
                       (if Count = 0 then Hex ("-") else Hex (F_Of (First)) & Buffer (First + 1, Count - 1));
                     Chain_Data : constant Byte_Array := Buffer (6, In_Chain);
                     Root_Data  : constant Byte_Array := Buffer (7 + In_Chain, In_Roots);
                     Chain      : X509.Certificates (1 .. In_Chain);
                     Roots      : X509.Certificates (1 .. In_Roots);
                     Readable   : Boolean := True;

                     procedure Read_All (Data : Byte_Array; First : Natural; List : out X509.Certificates) is
                        At_Byte : Natural := Data'First;
                        Ok      : Boolean;
                     begin
                        for I in List'Range loop
                           declare
                              Size : constant Natural := Hex (F_Of (First + I - 1))'Length;
                           begin
                              X509.Read (Data, At_Byte, At_Byte + Size - 1, List (I), Ok);
                              Readable := Readable and then Ok;
                              At_Byte := At_Byte + Size;
                           end;
                        end loop;
                     end Read_All;

                     Said : Unbounded_String;
                  begin
                     Read_All (Chain_Data, 6, Chain);
                     Read_All (Root_Data, 7 + In_Chain, Roots);
                     if not Readable then
                        Said := To_Unbounded_String ("unreadable");
                     else
                        Said := To_Unbounded_String
                          (Translate (X509.Verdict'Image (X509.Check (Chain_Data, Chain, Root_Data, Roots, F_Of (3),
                                                                      X509.Time'Value (F_Of (4)))),
                                      Ada.Strings.Maps.Constants.Lower_Case_Map));
                     end if;
                     Check (To_String (Said) = F_Of (2),
                            Here & " " & F_Of (2) & " for " & F_Of (3) & ", not " & To_String (Said));
                  end;
               elsif F_Of (1) = "x25519" then
                  declare
                     R  : Byte_Array (0 .. 31);
                     Ok : Boolean;
                  begin
                     X25519.Shared (Hex (F_Of (2)), Hex (F_Of (3)), R, Ok);
                     Check (R = Hex (F_Of (4)) and then Ok = (for some B of R => B /= 0), Here);
                  end;
               else
                  Check (False, Here & ": not a kind of line");
               end if;
            end;
         end;
      end loop;
      Close (F);
   end Referenced;

   --  Every root the system trusts: read, and those signed by themselves
   --  with a signature we know, checked.
   procedure System_Roots (Name : String) is
      F         : File_Type;
      Text      : Unbounded_String;
      From      : Positive := 1;
      Data      : Byte_Array (1 .. 16_384);
      Length    : Natural;
      Found, Ok : Boolean;
      C         : X509.Certificate;
      Read_Count, Self_Checked, Self_Signed : Natural := 0;
   begin
      if not Ada.Directories.Exists (Name) then
         Put_Line ("(no " & Name & ": the system's roots are not tried)");
         return;
      end if;
      Open (F, In_File, Name);
      while not End_Of_File (F) loop
         Append (Text, Get_Line (F) & ASCII.LF);
      end loop;
      Close (F);
      loop
         PEM.Next_Certificate (To_String (Text), From, Data, Length, Found);
         exit when not Found;
         X509.Read (Data, 1, Length, C, Ok);
         Check (Ok, Name & ": root number" & Natural'Image (Read_Count + 1) & " is read");
         Read_Count := Read_Count + 1;
         if Ok and then Data (C.Issuer.First .. C.Issuer.Last) = Data (C.Subject.First .. C.Subject.Last) then
            Self_Signed := Self_Signed + 1;
            if C.Algorithm /= X509.Unsupported and then C.Key /= X509.Unsupported_Key then
               Check (X509.Signed_By (Data (1 .. Length), C, Data (1 .. Length), C),
                      Name & ": root number" & Read_Count'Image & " is signed by itself");
               Self_Checked := Self_Checked + 1;
            end if;
         end if;
      end loop;
      Put_Line ("system roots:" & Read_Count'Image & " read," & Self_Signed'Image & " signed by themselves,"
                & Self_Checked'Image & " of those checked");
   end System_Roots;

begin
   Published;
   Referenced ("tests/data/hashes.txt");
   Referenced ("tests/data/ciphers.txt");
   Referenced ("tests/data/keys.txt");
   Referenced ("tests/data/signatures.txt");
   Referenced ("tests/data/chains.txt");
   System_Roots ("/etc/ssl/certs/ca-certificates.crt");
   Put_Line ("sigillum:" & Passed'Image & " passed," & Failed'Image & " failed");
   Set_Exit_Status (if Failed = 0 then Success else Failure);
end Test_Sigillum;
