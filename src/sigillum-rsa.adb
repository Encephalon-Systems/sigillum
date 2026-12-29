with Interfaces; use Interfaces;
with Sigillum.Big; use Sigillum.Big;
with Sigillum.SHA2; use Sigillum.SHA2;

package body Sigillum.RSA with SPARK_Mode is

   Min_Bits : constant := 2048;
   Max_Bits : constant := 4096;

   --  DigestInfo before the hash (RFC 8017, 9.2, note 1).
   function Digest_Info (Hash : Algorithm) return Byte_Array is
     (case Hash is
         when SHA_256 => [16#30#, 16#31#, 16#30#, 16#0D#, 16#06#, 16#09#, 16#60#, 16#86#, 16#48#, 16#01#,
                          16#65#, 16#03#, 16#04#, 16#02#, 16#01#, 16#05#, 16#00#, 16#04#, 16#20#],
         when SHA_384 => [16#30#, 16#41#, 16#30#, 16#0D#, 16#06#, 16#09#, 16#60#, 16#86#, 16#48#, 16#01#,
                          16#65#, 16#03#, 16#04#, 16#02#, 16#02#, 16#05#, 16#00#, 16#04#, 16#30#],
         when SHA_512 => [16#30#, 16#51#, 16#30#, 16#0D#, 16#06#, 16#09#, 16#60#, 16#86#, 16#48#, 16#01#,
                          16#65#, 16#03#, 16#04#, 16#02#, 16#03#, 16#05#, 16#00#, 16#04#, 16#40#]);

   --  EMSA-PKCS1-v1_5 (RFC 8017, 9.2): the whole encoding is built and
   --  compared, never parsed, so no lax parse can be forged against.
   function PKCS1_Fits (EM : Byte_Array; Hash : Algorithm; Digest : Byte_Array) return Boolean is
      Info     : constant Byte_Array := Digest_Info (Hash);
      T_Length : constant Natural := Info'Length + Digest'Length;
      Expected : Byte_Array (0 .. EM'Length - 1) := [others => 16#FF#];
   begin
      if EM'Length < T_Length + 11 then
         return False;
      end if;
      Expected (0) := 0;
      Expected (1) := 1;
      Expected (EM'Length - T_Length - 1) := 0;
      Expected (EM'Length - T_Length .. EM'Length - Digest'Length - 1) := Info;
      Expected (EM'Length - Digest'Length .. EM'Length - 1) := Digest;
      return Expected = EM;
   end PKCS1_Fits;

   --  MGF1 (RFC 8017, B.2.1) over Seed, into Mask.
   procedure MGF1 (Hash : Algorithm; Seed : Byte_Array; Mask : out Byte_Array)
   with Pre => Seed'Length <= 64 and then Seed'Last < Max_Index - 4 and then Mask'Length <= 1024
   is
      Size : constant Positive := Digest_Length (Hash);
      Done : Natural := 0;
      C    : Unsigned_32 := 0;
   begin
      Mask := [others => 0];
      while Done < Mask'Length loop
         pragma Loop_Variant (Increases => Done);
         declare
            Block : constant Byte_Array :=
              SHA2.Hash (Hash, Seed & [Byte (Shift_Right (C, 24)), Byte (Shift_Right (C, 16) and 16#FF#),
                                      Byte (Shift_Right (C, 8) and 16#FF#), Byte (C and 16#FF#)]);
            N     : constant Natural := Natural'Min (Size, Mask'Length - Done);
         begin
            Mask (Mask'First + Done .. Mask'First + Done + N - 1) := Block (0 .. N - 1);
            Done := Done + N;
            C := C + 1;
         end;
      end loop;
   end MGF1;

   --  EMSA-PSS-VERIFY (RFC 8017, 9.1.2), the salt as long as the hash.
   function PSS_Fits (EM : Byte_Array; Em_Bits : Positive; Hash : Algorithm; Digest : Byte_Array) return Boolean
   with Pre => EM'Length <= 1024 and then Digest'Length <= 64
   is
      H_Length  : constant Positive := Digest_Length (Hash);
      S_Length  : constant Positive := H_Length;
      DB_Length : constant Integer := EM'Length - H_Length - 1;
      Spare     : constant Integer := 8 * EM'Length - Em_Bits;   --  top bits that must be zero
   begin
      if EM'Length < H_Length + S_Length + 2 or else EM (EM'Last) /= 16#BC# or else Spare not in 0 .. 7 then
         return False;
      end if;
      declare
         Masked : constant Byte_Array (0 .. DB_Length - 1) := EM (EM'First .. EM'First + DB_Length - 1);
         H      : constant Byte_Array (0 .. H_Length - 1) := EM (EM'First + DB_Length .. EM'Last - 1);
         Mask   : Byte_Array (0 .. DB_Length - 1);
         DB     : Byte_Array (0 .. DB_Length - 1);
         Top    : constant Byte := Byte (Shift_Right (Unsigned_8'(16#FF#), Spare));
      begin
         if (Masked (0) and not Top) /= 0 then
            return False;
         end if;
         MGF1 (Hash, H, Mask);
         for I in DB'Range loop
            DB (I) := Masked (I) xor Mask (I);
         end loop;
         DB (0) := DB (0) and Top;
         if (for some I in 0 .. DB_Length - S_Length - 2 => DB (I) /= 0) or else DB (DB_Length - S_Length - 1) /= 1
         then
            return False;
         end if;
         return SHA2.Hash (Hash, [0 .. 7 => 0] & Digest & DB (DB_Length - S_Length .. DB_Length - 1)) = H;
      end;
   end PSS_Fits;

   function Verify
     (Modulus, Exponent : Byte_Array; Kind : Scheme; Hash : SHA2.Algorithm; Message, Signature : Byte_Array)
      return Boolean
   is
      First_Used : Natural;
   begin
      if Modulus'Length = 0 then
         return False;
      end if;
      First_Used := Modulus'First;
      --  Leading zero bytes (DER writes one before a top bit) are not the number's.
      while First_Used <= Modulus'Last and then Modulus (First_Used) = 0 loop
         pragma Loop_Invariant (First_Used >= Modulus'First);
         pragma Loop_Variant (Increases => First_Used);
         First_Used := First_Used + 1;
      end loop;
      if Modulus'Last - First_Used + 1 > Max_Bytes or else Exponent'Length > 4 or else Exponent'Length = 0 then
         return False;
      end if;
      declare
         N      : constant Number := From_Bytes (Modulus (First_Used .. Modulus'Last));
         E      : constant Number := From_Bytes (Exponent);
         Bits   : constant Natural := Bit_Length (N);
         K      : constant Natural := (Bits + 7) / 8;
         M      : Big.Modulus;
         Ok     : Boolean;
      begin
         if Bits < Min_Bits or else Bits > Max_Bits or else (E (0) and 1) = 0 or else E < [0 => 3, others => 0]
           or else Signature'Length /= K
         then
            return False;
         end if;
         declare
            S : constant Number := From_Bytes (Signature);
         begin
            if not (S < N) then
               return False;
            end if;
            Prepare (M, N, Ok);
            if not Ok then
               return False;
            end if;
            declare
               Decoded : constant Number := Power (M, S, Exponent);
               EM      : Byte_Array (0 .. K - 1);
               Fits    : Boolean;
               Digest  : constant Byte_Array := SHA2.Hash (Hash, Message);
            begin
               To_Bytes (Decoded, EM, Fits);
               case Kind is
                  when PKCS1 =>
                     return Fits and then PKCS1_Fits (EM, Hash, Digest);
                  when PSS =>
                     --  emBits = modBits - 1; when that is a whole number of bytes, the top byte is zero.
                     if (Bits - 1) mod 8 = 0 then
                        return EM (0) = 0 and then PSS_Fits (EM (1 .. K - 1), Bits - 1, Hash, Digest);
                     else
                        return PSS_Fits (EM, Bits - 1, Hash, Digest);
                     end if;
               end case;
            end;
         end;
      end;
   end Verify;

end Sigillum.RSA;
