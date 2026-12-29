with Sigillum.DER; use Sigillum.DER;
with Sigillum.ECDSA;
with Sigillum.RSA;
with Sigillum.SHA2; use Sigillum.SHA2;

package body Sigillum.X509 with SPARK_Mode is

   --  Object identifiers, as their contents are written (X.690, 8.19).
   RSA_Encryption   : constant Byte_Array := [16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#01#];
   RSA_With_SHA256  : constant Byte_Array := [16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#0B#];
   RSA_With_SHA384  : constant Byte_Array := [16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#0C#];
   RSA_With_SHA512  : constant Byte_Array := [16#2A#, 16#86#, 16#48#, 16#86#, 16#F7#, 16#0D#, 16#01#, 16#01#, 16#0D#];
   EC_Public_Key    : constant Byte_Array := [16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#02#, 16#01#];
   ECDSA_With_256   : constant Byte_Array := [16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#04#, 16#03#, 16#02#];
   ECDSA_With_384   : constant Byte_Array := [16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#04#, 16#03#, 16#03#];
   ECDSA_With_512   : constant Byte_Array := [16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#04#, 16#03#, 16#04#];
   Curve_P256       : constant Byte_Array := [16#2A#, 16#86#, 16#48#, 16#CE#, 16#3D#, 16#03#, 16#01#, 16#07#];
   Curve_P384       : constant Byte_Array := [16#2B#, 16#81#, 16#04#, 16#00#, 16#22#];
   Basic_Limits     : constant Byte_Array := [16#55#, 16#1D#, 16#13#];
   Key_Usage_OID    : constant Byte_Array := [16#55#, 16#1D#, 16#0F#];
   Alt_Names        : constant Byte_Array := [16#55#, 16#1D#, 16#11#];
   Extended_Usage   : constant Byte_Array := [16#55#, 16#1D#, 16#25#];
   Name_Limits      : constant Byte_Array := [16#55#, 16#1D#, 16#1E#];
   Any_Usage        : constant Byte_Array := [16#55#, 16#1D#, 16#25#, 16#00#];
   Server_Usage     : constant Byte_Array := [16#2B#, 16#06#, 16#01#, 16#05#, 16#05#, 16#07#, 16#03#, 16#01#];

   --  Start is always an index of the data (it is where E's enclosing
   --  element began); the bound is for the prover.
   function Whole_Of (E : Element; Start : Natural) return Span is ((Natural'Min (Start, Max_Index), E.Last));
   function Inside (E : Element) return Span is ((E.First, E.Last));

   function Same_Bytes (A_Data : Byte_Array; A : Span; B_Data : Byte_Array; B : Span) return Boolean is
     (A.Last - A.First = B.Last - B.First and then A.First >= A_Data'First and then A.Last <= A_Data'Last
      and then B.First >= B_Data'First and then B.Last <= B_Data'Last
      and then (for all I in 0 .. A.Last - A.First => A_Data (A.First + I) = B_Data (B.First + I)));

   --  A UTCTime (YYMMDDHHMMSSZ) or GeneralizedTime (YYYYMMDDHHMMSSZ).
   procedure Time_Of (Data : Byte_Array; E : Element; T : out Time; Ok : out Boolean) is
      Digits_Count : constant Natural := (if E.Tag = UTC_Time_Tag then 12 else 14);
      Value        : Long_Long_Integer := 0;
   begin
      T := 0;
      Ok := (E.Tag = UTC_Time_Tag or else E.Tag = General_Time_Tag) and then Length (E) = Digits_Count + 1
        and then Data (E.Last) = Character'Pos ('Z');
      if not Ok then
         return;
      end if;
      for I in E.First .. E.Last - 1 loop
         pragma Loop_Invariant (Value in 0 .. 10**14 - 1);
         if Data (I) not in Character'Pos ('0') .. Character'Pos ('9') then
            Ok := False;
            return;
         end if;
         if Value >= 10**13 then   --  never: there are at most 14 digits (for the prover)
            Ok := False;
            return;
         end if;
         declare
            Digit : constant Long_Long_Integer := Long_Long_Integer (Data (I) - Character'Pos ('0'));
         begin
            pragma Assert (Digit in 0 .. 9);
            pragma Assert (Value * 10 in 0 .. 10**14 - 10);
            Value := Value * 10 + Digit;
         end;
      end loop;
      if E.Tag = UTC_Time_Tag then
         --  RFC 5280, 4.1.2.5.1: YY below 50 is 20YY.
         Value := Value + (if Value / 10**10 < 50 then 20 else 19) * 10**12;
      end if;
      if Value > Long_Long_Integer (Time'Last) then
         Ok := False;   --  digits that are no date, like 99999999999999
         return;
      end if;
      T := Time (Value);
   end Time_Of;

   --  The extensions, List's contents: a SEQUENCE of Extension. Each kind used
   --  here is read by its own step; an unknown critical one refuses the
   --  certificate, and so does any kind given twice.
   procedure Read_Extensions (Data : Byte_Array; List : Element; C : in out Certificate; Ok : out Boolean) is
      Pos  : Natural := List.First;
      Ext  : Element;
      Seen : array (1 .. 5) of Boolean := [others => False];
   begin
      Ok := True;
      while Pos <= List.Last loop
         declare
            Id, Critical_E, Value : Element;
            Critical : Boolean := False;
            Known    : Natural := 0;

            --  The extension's header: its OID, the critical flag (DER writes it
            --  only as TRUE), and its value, an OCTET STRING ending the entry.
            procedure Read_Header is
            begin
               Expect (Data, Pos, List.Last, Sequence_Tag, Ext, Ok);
               if not Ok then
                  return;
               end if;
               Pos := Ext.Next;
               Expect (Data, Ext.First, Ext.Last, OID_Tag, Id, Ok);
               if not Ok then
                  return;
               end if;
               Read (Data, Id.Next, Ext.Last, Value, Ok);
               if not Ok then
                  return;
               end if;
               if Value.Tag = Boolean_Tag then
                  Critical_E := Value;
                  --  DER writes no default: a critical flag is present only as TRUE.
                  if Length (Critical_E) /= 1 or else Data (Critical_E.First) /= 16#FF# then
                     Ok := False;
                     return;
                  end if;
                  Critical := True;
                  Read (Data, Critical_E.Next, Ext.Last, Value, Ok);
                  if not Ok then
                     return;
                  end if;
               end if;
               if Value.Tag /= Octet_String_Tag or else Value.Next /= Ext.Last + 1 then
                  Ok := False;
                  return;
               end if;
            end Read_Header;

            --  basicConstraints: cA (TRUE only, when given) and pathLenConstraint.
            procedure Read_Basic_Constraints is
               S, Item : Element;
            begin
               Expect (Data, Value.First, Value.Last, Sequence_Tag, S, Ok);
               Ok := Ok and then S.Next = Value.Last + 1;
               if Ok and then S.First <= S.Last then
                  Read (Data, S.First, S.Last, Item, Ok);
                  if Ok and then Item.Tag = Boolean_Tag then
                     Ok := Length (Item) = 1 and then Data (Item.First) = 16#FF#;
                     C.Is_CA := True;
                     if Ok and then Item.Next <= S.Last then
                        Read (Data, Item.Next, S.Last, Item, Ok);
                     else
                        Item.Tag := 0;
                     end if;
                  end if;
                  if Ok and then Item.Tag = Integer_Tag then
                     Ok := Length (Item) = 1 and then Data (Item.First) < 16#80# and then Item.Next = S.Last + 1;
                     if Ok then
                        C.Path_Limit := Integer (Data (Item.First));
                     end if;
                  elsif Ok and then Item.Tag /= 0 and then Item.Tag /= Boolean_Tag then
                     Ok := False;
                  end if;
               end if;
            end Read_Basic_Constraints;

            --  keyUsage: digitalSignature and keyCertSign, the two bits used here.
            procedure Read_Key_Usage is
               Bits : Element;
            begin
               Expect (Data, Value.First, Value.Last, Bit_String_Tag, Bits, Ok);
               Ok := Ok and then Bits.Next = Value.Last + 1 and then Length (Bits) >= 2;
               if Ok then
                  C.Has_Key_Usage := True;
                  C.Signs_Data := (Data (Bits.First + 1) and 16#80#) /= 0;
                  C.Signs_Certificates := (Data (Bits.First + 1) and 16#04#) /= 0;
               end if;
            end Read_Key_Usage;

            --  subjectAltName: the names, kept as a span for Name_Fits.
            procedure Read_Alt_Names is
               S : Element;
            begin
               Expect (Data, Value.First, Value.Last, Sequence_Tag, S, Ok);
               Ok := Ok and then S.Next = Value.Last + 1;
               C.Names := Inside (S);
            end Read_Alt_Names;

            --  extKeyUsage: whether serverAuth (or anyExtendedKeyUsage) is among them.
            procedure Read_Extended_Usage is
               S, Usage : Element;
               At_Usage : Natural;
            begin
               Expect (Data, Value.First, Value.Last, Sequence_Tag, S, Ok);
               Ok := Ok and then S.Next = Value.Last + 1;
               C.Has_Extended_Usage := True;
               At_Usage := S.First;
               while Ok and then At_Usage <= S.Last loop
                  Expect (Data, At_Usage, S.Last, OID_Tag, Usage, Ok);
                  if Ok then
                     C.For_Servers := C.For_Servers or else Holds (Data, Usage, Server_Usage)
                       or else Holds (Data, Usage, Any_Usage);
                     At_Usage := Usage.Next;
                  end if;
               end loop;
            end Read_Extended_Usage;

         begin
            Read_Header;
            if not Ok then
               return;
            end if;
            if Holds (Data, Id, Basic_Limits) then
               Known := 1;
               Read_Basic_Constraints;
            elsif Holds (Data, Id, Key_Usage_OID) then
               Known := 2;
               Read_Key_Usage;
            elsif Holds (Data, Id, Alt_Names) then
               Known := 3;
               Read_Alt_Names;
            elsif Holds (Data, Id, Extended_Usage) then
               Known := 4;
               Read_Extended_Usage;
            elsif Holds (Data, Id, Name_Limits) then
               Known := 5;
               C.Name_Constrained := True;
            elsif Critical then
               Ok := False;   --  RFC 5280, 4.2: an unknown critical extension refuses the certificate
            end if;

            if not Ok then
               return;
            end if;
            if Known > 0 then
               if Seen (Known) then
                  Ok := False;   --  the same extension twice
                  return;
               end if;
               Seen (Known) := True;
            end if;
         end;
      end loop;
   end Read_Extensions;

   procedure Read (Data : Byte_Array; First, Last : Natural; C : out Certificate; Ok : out Boolean) is
      Cert, TBS, Alg, Sig, Item, Inner_Alg, Validity, T1, T2, Info, Key_Alg, Key_Id, Key_Param, Key_Bits : Element;
      Pos : Natural;

      --  The signature's algorithm, from its OID.
      procedure Read_Algorithm is
      begin
         declare
            Id : Element;
         begin
            Expect (Data, Alg.First, Alg.Last, OID_Tag, Id, Ok);
            if not Ok then
               return;
            end if;
            C.Algorithm :=
              (if Holds (Data, Id, RSA_With_SHA256) then RSA_SHA256
               elsif Holds (Data, Id, RSA_With_SHA384) then RSA_SHA384
               elsif Holds (Data, Id, RSA_With_SHA512) then RSA_SHA512
               elsif Holds (Data, Id, ECDSA_With_256) then ECDSA_SHA256
               elsif Holds (Data, Id, ECDSA_With_384) then ECDSA_SHA384
               elsif Holds (Data, Id, ECDSA_With_512) then ECDSA_SHA512
               else Unsupported);
         end;
      end Read_Algorithm;

      --  [0] version (v1 to v3, when given), then the serial number: at
      --  most 20 octets by RFC 5280 (32 taken, for certificates in use).
      procedure Read_Version_And_Serial is
      begin
         Pos := TBS.First;
         Read (Data, Pos, TBS.Last, Item, Ok);
         if not Ok then
            return;
         end if;
         if Item.Tag = DER.Context (0) then
            declare
               V : Element;
            begin
               Expect (Data, Item.First, Item.Last, Integer_Tag, V, Ok);
               Ok := Ok and then V.Next = Item.Last + 1 and then Length (V) = 1 and then Data (V.First) <= 2;
               if not Ok then
                  return;
               end if;
            end;
            Pos := Item.Next;
         end if;
         Expect (Data, Pos, TBS.Last, Integer_Tag, Item, Ok);   --  the serial number
         if not Ok or else Length (Item) = 0 or else Length (Item) > 32 then
            Ok := False;
            return;
         end if;
      end Read_Version_And_Serial;

      --  notBefore and notAfter, the validity's only two times.
      procedure Read_Validity is
      begin
         Read (Data, Validity.First, Validity.Last, T1, Ok);
         if Ok then
            Time_Of (Data, T1, C.Not_Before, Ok);
         end if;
         if Ok then
            Read (Data, T1.Next, Validity.Last, T2, Ok);
         end if;
         if Ok then
            Time_Of (Data, T2, C.Not_After, Ok);
         end if;
         if not Ok or else T2.Next /= Validity.Last + 1 then
            Ok := False;
            return;
         end if;
      end Read_Validity;

      --  The public key, as an RSA modulus and exponent or a P-256/P-384
      --  point. A key that cannot be read leaves the key unusable; it does
      --  not make the certificate broken.
      procedure Read_Key is
      begin
         Expect (Data, Info.First, Info.Last, Sequence_Tag, Key_Alg, Ok);
         if Ok then
            Expect (Data, Key_Alg.First, Key_Alg.Last, OID_Tag, Key_Id, Ok);
         end if;
         if Ok then
            Expect (Data, Key_Alg.Next, Info.Last, Bit_String_Tag, Key_Bits, Ok);
         end if;
         if not Ok or else Key_Bits.Next /= Info.Last + 1 or else Length (Key_Bits) < 2
           or else Data (Key_Bits.First) /= 0
         then
            Ok := False;
            return;
         end if;
         if Holds (Data, Key_Id, RSA_Encryption) then
            declare
               Key_Seq, N, E : Element;
            begin
               Expect (Data, Key_Bits.First + 1, Key_Bits.Last, Sequence_Tag, Key_Seq, Ok);
               if Ok then
                  Expect (Data, Key_Seq.First, Key_Seq.Last, Integer_Tag, N, Ok);
               end if;
               if Ok then
                  Expect (Data, N.Next, Key_Seq.Last, Integer_Tag, E, Ok);
               end if;
               if Ok and then E.Next = Key_Seq.Last + 1 and then Key_Seq.Next = Key_Bits.Last + 1 then
                  C.Key := RSA_Key;
                  C.Key_Main := Inside (N);
                  C.Key_Exponent := Inside (E);
               end if;
               Ok := True;   --  a key we cannot read is unusable, not a broken certificate
            end;
         elsif Holds (Data, Key_Id, EC_Public_Key) then
            Read (Data, Key_Id.Next, Key_Alg.Last, Key_Param, Ok);
            if Ok and then Key_Param.Tag = OID_Tag and then Key_Param.Next = Key_Alg.Last + 1 then
               C.Key := (if Holds (Data, Key_Param, Curve_P256) then EC_P256
                         elsif Holds (Data, Key_Param, Curve_P384) then EC_P384
                         else Unsupported_Key);
               C.Key_Main := (Key_Bits.First + 1, Key_Bits.Last);
            end if;
            Ok := True;
         end if;
      end Read_Key;

      --  After the key: [1] and [2] (unique identifiers, unused), and [3]
      --  the extensions. Anything else is refused.
      procedure Read_Optional_Fields is
      begin
         Pos := Info.Next;
         while Pos <= TBS.Last loop
            Read (Data, Pos, TBS.Last, Item, Ok);
            if not Ok then
               return;
            end if;
            if Item.Tag = DER.Context (3) then
               declare
                  List : Element;
               begin
                  Expect (Data, Item.First, Item.Last, Sequence_Tag, List, Ok);
                  if not Ok or else List.Next /= Item.Last + 1 then
                     Ok := False;
                     return;
                  end if;
                  Read_Extensions (Data, List, C, Ok);
                  if not Ok then
                     return;
                  end if;
               end;
            elsif Item.Tag not in DER.Context_Primitive (1) | DER.Context_Primitive (2)
                                | DER.Context (1) | DER.Context (2)
            then
               Ok := False;
               return;
            end if;
            Pos := Item.Next;
         end loop;
         Ok := True;
      end Read_Optional_Fields;

   begin
      C := (others => <>);
      Expect (Data, First, Last, Sequence_Tag, Cert, Ok);
      if not Ok or else Cert.Next - 1 /= Last then
         Ok := False;
         return;
      end if;
      C.Whole := (First, Last);
      Expect (Data, Cert.First, Cert.Last, Sequence_Tag, TBS, Ok);
      if not Ok then
         return;
      end if;
      C.Signed := Whole_Of (TBS, Cert.First);
      Expect (Data, TBS.Next, Cert.Last, Sequence_Tag, Alg, Ok);
      if not Ok then
         return;
      end if;
      Expect (Data, Alg.Next, Cert.Last, Bit_String_Tag, Sig, Ok);
      if not Ok or else Sig.Next /= Cert.Last + 1 or else Length (Sig) < 2 or else Data (Sig.First) /= 0 then
         Ok := False;
         return;
      end if;
      C.Signature := (Sig.First + 1, Sig.Last);

      Read_Algorithm;
      if not Ok then
         return;
      end if;

      --  tbsCertificate: [0] version, serial, signature, issuer, validity, subject, key, [1] [2] [3].
      Read_Version_And_Serial;
      if not Ok then
         return;
      end if;
      Expect (Data, Item.Next, TBS.Last, Sequence_Tag, Inner_Alg, Ok);
      --  RFC 5280, 4.1.1.2: the same algorithm inside and outside the signed part.
      if not Ok or else not Same_Bytes (Data, Inside (Inner_Alg), Data, Inside (Alg)) then
         Ok := False;
         return;
      end if;
      Expect (Data, Inner_Alg.Next, TBS.Last, Sequence_Tag, Item, Ok);
      if not Ok then
         return;
      end if;
      C.Issuer := Whole_Of (Item, Inner_Alg.Next);
      Expect (Data, Item.Next, TBS.Last, Sequence_Tag, Validity, Ok);
      if not Ok then
         return;
      end if;
      Read_Validity;
      if not Ok then
         return;
      end if;
      Expect (Data, Validity.Next, TBS.Last, Sequence_Tag, Item, Ok);
      if not Ok then
         return;
      end if;
      C.Subject := Whole_Of (Item, Validity.Next);

      --  SubjectPublicKeyInfo: SEQUENCE { SEQUENCE { OID, parameters }, BIT STRING }.
      Expect (Data, Item.Next, TBS.Last, Sequence_Tag, Info, Ok);
      if not Ok then
         return;
      end if;
      C.Key_Info := Whole_Of (Info, Item.Next);
      Read_Key;
      if not Ok then
         return;
      end if;

      Read_Optional_Fields;
   end Read;

   function Lower (B : Byte) return Byte is
     (if B in Character'Pos ('A') .. Character'Pos ('Z') then B + 32 else B);

   --  Whether the DNS name Data (Name) stands for Host.
   function Name_Fits (Data : Byte_Array; Name : Span; Host : String) return Boolean is
      Length : constant Natural := (if Name.Last >= Name.First then Name.Last - Name.First + 1 else 0);
   begin
      if Length = 0 or else Host'Length = 0 or else Name.First < Data'First or else Name.Last > Data'Last then
         return False;
      end if;
      if Length >= 3 and then Data (Name.First) = Character'Pos ('*')
        and then Data (Name.First + 1) = Character'Pos ('.')
      then
         --  "*.rest": Host is one label (no dot, not empty), a dot, then rest.
         declare
            Rest : constant Natural := Length - 1;   --  ".rest"
            Dot  : Natural := 0;
         begin
            for I in Host'Range loop
               if Host (I) = '.' then
                  Dot := I;
                  exit;
               end if;
            end loop;
            if Dot = 0 or else Dot = Host'First or else Host'Last - Dot + 1 /= Rest then
               return False;
            end if;
            --  The rest must itself hold two labels: no "*.com".
            if (for all I in Name.First + 2 .. Name.Last => Data (I) /= Character'Pos ('.')) then
               return False;
            end if;
            return (for all I in 0 .. Rest - 1 =>
                      Lower (Data (Name.First + 1 + I)) = Character'Pos (Host (Dot + I)));
         end;
      end if;
      return Length = Host'Length
        and then (for all I in 0 .. Length - 1 =>
                    Lower (Data (Name.First + I)) = Character'Pos (Host (Host'First + I)));
   end Name_Fits;

   function Names_Host (Data : Byte_Array; C : Certificate; Host : String) return Boolean is
      Pos  : Natural := C.Names.First;
      Item : Element;
      Ok   : Boolean;
   begin
      if Host'Length = 0 or else (for some Ch of Host => Ch not in 'a' .. 'z' | '0' .. '9' | '-' | '.') then
         return False;   --  lower-case ASCII names only (an IDN comes as its xn-- form)
      end if;
      while Pos <= C.Names.Last loop
         pragma Loop_Variant (Increases => Pos);
         Read (Data, Pos, C.Names.Last, Item, Ok);
         exit when not Ok;
         if Item.Tag = DER.Context_Primitive (2) and then Name_Fits (Data, Inside (Item), Host) then
            return True;
         end if;
         Pos := Item.Next;
      end loop;
      return False;
   end Names_Host;

   function Checked
     (Child_Data : Byte_Array; Child : Certificate; Parent_Data : Byte_Array; Parent : Certificate) return Boolean
   with Pre => Within (Child_Data, Child.Signed) and then Within (Child_Data, Child.Signature)
               and then Within (Parent_Data, Parent.Key_Main) and then Within (Parent_Data, Parent.Key_Exponent);

   --  Whether S is empty or lies inside Data.
   function Within (Data : Byte_Array; S : Span) return Boolean is
     (S.Last < S.First or else (S.First >= Data'First and then S.Last <= Data'Last));

   function Signed_By
     (Child_Data : Byte_Array; Child : Certificate; Parent_Data : Byte_Array; Parent : Certificate) return Boolean
   is
   begin
      --  Read gives spans inside the certificate's bytes; one that is not
      --  (a Certificate made some other way) signs nothing.
      if not (Within (Child_Data, Child.Signed) and then Within (Child_Data, Child.Signature)
              and then Within (Parent_Data, Parent.Key_Main) and then Within (Parent_Data, Parent.Key_Exponent))
      then
         return False;
      end if;
      return Checked (Child_Data, Child, Parent_Data, Parent);
   end Signed_By;

   function Checked
     (Child_Data : Byte_Array; Child : Certificate; Parent_Data : Byte_Array; Parent : Certificate) return Boolean
   is
      Message   : Byte_Array renames Child_Data (Child.Signed.First .. Child.Signed.Last);
      Signature : Byte_Array renames Child_Data (Child.Signature.First .. Child.Signature.Last);
      Hash      : constant Algorithm :=
        (case Child.Algorithm is
            when RSA_SHA256 | ECDSA_SHA256 => SHA_256,
            when RSA_SHA384 | ECDSA_SHA384 => SHA_384,
            when others => SHA_512);
   begin
      case Child.Algorithm is
         when RSA_SHA256 | RSA_SHA384 | RSA_SHA512 =>
            return Parent.Key = RSA_Key
              and then RSA.Verify (Parent_Data (Parent.Key_Main.First .. Parent.Key_Main.Last),
                                   Parent_Data (Parent.Key_Exponent.First .. Parent.Key_Exponent.Last),
                                   RSA.PKCS1, Hash, Message, Signature);
         when ECDSA_SHA256 | ECDSA_SHA384 | ECDSA_SHA512 =>
            return Parent.Key in EC_P256 | EC_P384
              and then ECDSA.Verify ((if Parent.Key = EC_P256 then ECDSA.P_256 else ECDSA.P_384),
                                     Parent_Data (Parent.Key_Main.First .. Parent.Key_Main.Last),
                                     Hash, Message, Signature);
         when Unsupported =>
            return False;
      end case;
   end Checked;

   function Check
     (Chain_Data : Byte_Array; Chain : Certificates; Root_Data : Byte_Array; Roots : Certificates;
      Host : String; Now : Time) return Verdict
   is
      Leaf : constant Certificate := Chain (Chain'First);
      type Used_Set is array (Chain'Range) of Boolean;

      function In_Time (C : Certificate) return Boolean is (C.Not_Before <= Now and then Now <= C.Not_After);

      --  Whether C may sign certificates, with Below intermediates under it.
      function May_Issue (C : Certificate; Below : Natural) return Boolean is
        (C.Is_CA and then (not C.Has_Key_Usage or else C.Signs_Certificates)
         and then (C.Path_Limit < 0 or else Below <= C.Path_Limit)
         and then not C.Name_Constrained and then In_Time (C));

      --  Whether Child (in the chain) reaches a root, through intermediates
      --  not yet Used; Below intermediates lie under Child already.
      function Reaches (Child : Certificate; Below : Natural; Used : Used_Set; Depth : Natural) return Boolean
      with Subprogram_Variant => (Decreases => Depth)
      is
      begin
         for R of Roots loop
            if Same_Bytes (Chain_Data, Child.Issuer, Root_Data, R.Subject)
              and then In_Time (R) and then (not R.Has_Key_Usage or else R.Signs_Certificates)
              and then (R.Path_Limit < 0 or else Below <= R.Path_Limit)
              and then not R.Name_Constrained
              and then Signed_By (Chain_Data, Child, Root_Data, R)
            then
               return True;
            end if;
         end loop;
         if Depth = 0 then
            return False;
         end if;
         for I in Chain'Range loop
            if I /= Chain'First   --  the server's own certificate does not issue itself
              and then not Used (I)
              and then Same_Bytes (Chain_Data, Child.Issuer, Chain_Data, Chain (I).Subject)
              and then May_Issue (Chain (I), Below)
              and then Below < Natural'Last
              and then Signed_By (Chain_Data, Child, Chain_Data, Chain (I))
            then
               declare
                  Now_Used : Used_Set := Used;
               begin
                  Now_Used (I) := True;
                  if Reaches (Chain (I), Below + 1, Now_Used, Depth - 1) then
                     return True;
                  end if;
               end;
            end if;
         end loop;
         return False;
      end Reaches;
   begin
      if not Names_Host (Chain_Data, Leaf, Host) then
         return Wrong_Host;
      elsif Now > Leaf.Not_After then
         return Expired;
      elsif Now < Leaf.Not_Before then
         return Not_Yet_Valid;
      elsif (Leaf.Has_Extended_Usage and then not Leaf.For_Servers)
        or else (Leaf.Has_Key_Usage and then not Leaf.Signs_Data)
      then
         return Not_For_Servers;
      elsif not Reaches (Leaf, 0, [others => False], 6) then
         return No_Path;
      end if;
      return Trusted;
   end Check;

end Sigillum.X509;
