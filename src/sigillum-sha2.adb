package body Sigillum.SHA2 with SPARK_Mode is

   --  FIPS 180-4, 4.2.2 and 4.2.3, and 5.3: fractional parts of the cube
   --  and square roots of the first primes (computed by tools/constants.py).
   K_256 : constant array (0 .. 63) of Unsigned_32 :=
     [16#428A2F98#, 16#71374491#, 16#B5C0FBCF#, 16#E9B5DBA5#, 16#3956C25B#, 16#59F111F1#,
      16#923F82A4#, 16#AB1C5ED5#, 16#D807AA98#, 16#12835B01#, 16#243185BE#, 16#550C7DC3#,
      16#72BE5D74#, 16#80DEB1FE#, 16#9BDC06A7#, 16#C19BF174#, 16#E49B69C1#, 16#EFBE4786#,
      16#0FC19DC6#, 16#240CA1CC#, 16#2DE92C6F#, 16#4A7484AA#, 16#5CB0A9DC#, 16#76F988DA#,
      16#983E5152#, 16#A831C66D#, 16#B00327C8#, 16#BF597FC7#, 16#C6E00BF3#, 16#D5A79147#,
      16#06CA6351#, 16#14292967#, 16#27B70A85#, 16#2E1B2138#, 16#4D2C6DFC#, 16#53380D13#,
      16#650A7354#, 16#766A0ABB#, 16#81C2C92E#, 16#92722C85#, 16#A2BFE8A1#, 16#A81A664B#,
      16#C24B8B70#, 16#C76C51A3#, 16#D192E819#, 16#D6990624#, 16#F40E3585#, 16#106AA070#,
      16#19A4C116#, 16#1E376C08#, 16#2748774C#, 16#34B0BCB5#, 16#391C0CB3#, 16#4ED8AA4A#,
      16#5B9CCA4F#, 16#682E6FF3#, 16#748F82EE#, 16#78A5636F#, 16#84C87814#, 16#8CC70208#,
      16#90BEFFFA#, 16#A4506CEB#, 16#BEF9A3F7#, 16#C67178F2#];
   K_512 : constant array (0 .. 79) of Unsigned_64 :=
     [16#428A2F98D728AE22#, 16#7137449123EF65CD#, 16#B5C0FBCFEC4D3B2F#, 16#E9B5DBA58189DBBC#,
      16#3956C25BF348B538#, 16#59F111F1B605D019#, 16#923F82A4AF194F9B#, 16#AB1C5ED5DA6D8118#,
      16#D807AA98A3030242#, 16#12835B0145706FBE#, 16#243185BE4EE4B28C#, 16#550C7DC3D5FFB4E2#,
      16#72BE5D74F27B896F#, 16#80DEB1FE3B1696B1#, 16#9BDC06A725C71235#, 16#C19BF174CF692694#,
      16#E49B69C19EF14AD2#, 16#EFBE4786384F25E3#, 16#0FC19DC68B8CD5B5#, 16#240CA1CC77AC9C65#,
      16#2DE92C6F592B0275#, 16#4A7484AA6EA6E483#, 16#5CB0A9DCBD41FBD4#, 16#76F988DA831153B5#,
      16#983E5152EE66DFAB#, 16#A831C66D2DB43210#, 16#B00327C898FB213F#, 16#BF597FC7BEEF0EE4#,
      16#C6E00BF33DA88FC2#, 16#D5A79147930AA725#, 16#06CA6351E003826F#, 16#142929670A0E6E70#,
      16#27B70A8546D22FFC#, 16#2E1B21385C26C926#, 16#4D2C6DFC5AC42AED#, 16#53380D139D95B3DF#,
      16#650A73548BAF63DE#, 16#766A0ABB3C77B2A8#, 16#81C2C92E47EDAEE6#, 16#92722C851482353B#,
      16#A2BFE8A14CF10364#, 16#A81A664BBC423001#, 16#C24B8B70D0F89791#, 16#C76C51A30654BE30#,
      16#D192E819D6EF5218#, 16#D69906245565A910#, 16#F40E35855771202A#, 16#106AA07032BBD1B8#,
      16#19A4C116B8D2D0C8#, 16#1E376C085141AB53#, 16#2748774CDF8EEB99#, 16#34B0BCB5E19B48A8#,
      16#391C0CB3C5C95A63#, 16#4ED8AA4AE3418ACB#, 16#5B9CCA4F7763E373#, 16#682E6FF3D6B2B8A3#,
      16#748F82EE5DEFB2FC#, 16#78A5636F43172F60#, 16#84C87814A1F0AB72#, 16#8CC702081A6439EC#,
      16#90BEFFFA23631E28#, 16#A4506CEBDE82BDE9#, 16#BEF9A3F7B2C67915#, 16#C67178F2E372532B#,
      16#CA273ECEEA26619C#, 16#D186B8C721C0C207#, 16#EADA7DD6CDE0EB1E#, 16#F57D4F7FEE6ED178#,
      16#06F067AA72176FBA#, 16#0A637DC5A2C898A6#, 16#113F9804BEF90DAE#, 16#1B710B35131C471B#,
      16#28DB77F523047D84#, 16#32CAAB7B40C72493#, 16#3C9EBE0A15C9BEBC#, 16#431D67C49C100D4C#,
      16#4CC5D4BECB3E42B6#, 16#597F299CFC657E2A#, 16#5FCB6FAB3AD6FAEC#, 16#6C44198C4A475817#];
   Start_256 : constant array (0 .. 7) of Unsigned_32 :=
     [16#6A09E667#, 16#BB67AE85#, 16#3C6EF372#, 16#A54FF53A#,
      16#510E527F#, 16#9B05688C#, 16#1F83D9AB#, 16#5BE0CD19#];
   Start_384 : constant array (0 .. 7) of Unsigned_64 :=
     [16#CBBB9D5DC1059ED8#, 16#629A292A367CD507#, 16#9159015A3070DD17#, 16#152FECD8F70E5939#,
      16#67332667FFC00B31#, 16#8EB44A8768581511#, 16#DB0C2E0D64F98FA7#, 16#47B5481DBEFA4FA4#];
   Start_512 : constant array (0 .. 7) of Unsigned_64 :=
     [16#6A09E667F3BCC908#, 16#BB67AE8584CAA73B#, 16#3C6EF372FE94F82B#, 16#A54FF53A5F1D36F1#,
      16#510E527FADE682D1#, 16#9B05688C2B3E6C1F#, 16#1F83D9ABFB41BD6B#, 16#5BE0CD19137E2179#];


   type Schedule_32 is array (0 .. 63) of Unsigned_32;
   type Schedule_64 is array (0 .. 79) of Unsigned_64;

   --  A schedule is drawn from the message, which may be a key: it is
   --  cleared at the end, by calls the compiler keeps (see Sigillum.Wipe).
   procedure Clear (W : out Schedule_32)
   with Post => (for all X of W => X = 0);
   pragma No_Inline (Clear);
   procedure Clear (W : out Schedule_64)
   with Post => (for all X of W => X = 0);
   pragma No_Inline (Clear);

   procedure Clear (W : out Schedule_32) is
   begin
      W := [others => 0];
   end Clear;

   procedure Clear (W : out Schedule_64) is
   begin
      W := [others => 0];
   end Clear;

   --  One block of SHA-256 into H: Data (From .. From + 63).
   procedure Compress_256 (H : in out State_32; Data : Byte_Array; From : Natural)
   with Pre => From >= Data'First and then From <= Data'Last and then Data'Last - From >= 63
   is
      W : Schedule_32 := [others => 0];
      A, B, C, D, E, F, G, HH, T1, T2 : Unsigned_32;
   begin
      for T in 0 .. 15 loop
         W (T) := Shift_Left (Unsigned_32 (Data (From + 4 * T)), 24)
           or Shift_Left (Unsigned_32 (Data (From + 4 * T + 1)), 16)
           or Shift_Left (Unsigned_32 (Data (From + 4 * T + 2)), 8)
           or Unsigned_32 (Data (From + 4 * T + 3));
      end loop;
      for T in 16 .. 63 loop
         W (T) := (Rotate_Right (W (T - 2), 17) xor Rotate_Right (W (T - 2), 19) xor Shift_Right (W (T - 2), 10))
           + W (T - 7)
           + (Rotate_Right (W (T - 15), 7) xor Rotate_Right (W (T - 15), 18) xor Shift_Right (W (T - 15), 3))
           + W (T - 16);
      end loop;
      A := H (0); B := H (1); C := H (2); D := H (3);
      E := H (4); F := H (5); G := H (6); HH := H (7);
      for T in 0 .. 63 loop
         T1 := HH + (Rotate_Right (E, 6) xor Rotate_Right (E, 11) xor Rotate_Right (E, 25))
           + ((E and F) xor ((not E) and G)) + K_256 (T) + W (T);
         T2 := (Rotate_Right (A, 2) xor Rotate_Right (A, 13) xor Rotate_Right (A, 22))
           + ((A and B) xor (A and C) xor (B and C));
         HH := G; G := F; F := E; E := D + T1;
         D := C; C := B; B := A; A := T1 + T2;
      end loop;
      H (0) := H (0) + A; H (1) := H (1) + B; H (2) := H (2) + C; H (3) := H (3) + D;
      H (4) := H (4) + E; H (5) := H (5) + F; H (6) := H (6) + G; H (7) := H (7) + HH;
      Clear (W);
   end Compress_256;

   --  One block of SHA-512 (or 384) into H: Data (From .. From + 127).
   procedure Compress_512 (H : in out State_64; Data : Byte_Array; From : Natural)
   with Pre => From >= Data'First and then From <= Data'Last and then Data'Last - From >= 127
   is
      W : Schedule_64 := [others => 0];
      A, B, C, D, E, F, G, HH, T1, T2 : Unsigned_64;
   begin
      for T in 0 .. 15 loop
         W (T) := 0;
         for I in 0 .. 7 loop
            W (T) := Shift_Left (W (T), 8) or Unsigned_64 (Data (From + 8 * T + I));
         end loop;
      end loop;
      for T in 16 .. 79 loop
         W (T) := (Rotate_Right (W (T - 2), 19) xor Rotate_Right (W (T - 2), 61) xor Shift_Right (W (T - 2), 6))
           + W (T - 7)
           + (Rotate_Right (W (T - 15), 1) xor Rotate_Right (W (T - 15), 8) xor Shift_Right (W (T - 15), 7))
           + W (T - 16);
      end loop;
      A := H (0); B := H (1); C := H (2); D := H (3);
      E := H (4); F := H (5); G := H (6); HH := H (7);
      for T in 0 .. 79 loop
         T1 := HH + (Rotate_Right (E, 14) xor Rotate_Right (E, 18) xor Rotate_Right (E, 41))
           + ((E and F) xor ((not E) and G)) + K_512 (T) + W (T);
         T2 := (Rotate_Right (A, 28) xor Rotate_Right (A, 34) xor Rotate_Right (A, 39))
           + ((A and B) xor (A and C) xor (B and C));
         HH := G; G := F; F := E; E := D + T1;
         D := C; C := B; B := A; A := T1 + T2;
      end loop;
      H (0) := H (0) + A; H (1) := H (1) + B; H (2) := H (2) + C; H (3) := H (3) + D;
      H (4) := H (4) + E; H (5) := H (5) + F; H (6) := H (6) + G; H (7) := H (7) + HH;
      Clear (W);
   end Compress_512;

   --  The full buffer, into the state.
   procedure Compress (C : in out Context) is
   begin
      if C.Kind = SHA_256 then
         Compress_256 (C.H32, C.Buffer, 0);
      else
         Compress_512 (C.H64, C.Buffer, 0);
      end if;
   end Compress;

   function Start (Kind : Algorithm) return Context is
      C : Context;
   begin
      C.Kind := Kind;
      case Kind is
         when SHA_256 => C.H32 := State_32 (Start_256);
         when SHA_384 => C.H64 := State_64 (Start_384);
         when SHA_512 => C.H64 := State_64 (Start_512);
      end case;
      return C;
   end Start;

   procedure Add (C : in out Context; Data : Byte_Array) is
      Size : constant Positive := Block_Length (C.Kind);
      N    : Natural := C.Filled;
   begin
      for B of Data loop
         pragma Loop_Invariant (N < Size and then Size = Block_Length (C.Kind));
         C.Buffer (N) := B;
         N := N + 1;
         if N = Size then
            Compress (C);
            N := 0;
         end if;
         C.Length := C.Length + 1;
      end loop;
      C.Filled := N;
   end Add;

   procedure Wipe (C : in out Context) is
      Kind : constant Algorithm := C.Kind;
   begin
      C := (Kind => Kind, others => <>);
   end Wipe;

   procedure Finish (C : in out Context; Digest : out Byte_Array) is
      Size   : constant Positive := Block_Length (C.Kind);
      Tail   : constant Positive := (if C.Kind = SHA_256 then 8 else 16);   --  the length's bytes
      Bits   : constant Unsigned_64 := Shift_Left (C.Length, 3);
      High   : constant Unsigned_64 := Shift_Right (C.Length, 61);
      N      : Natural := C.Filled;
   begin
      Digest := [others => 0];
      C.Buffer (N) := 16#80#;
      N := N + 1;
      if N > Size - Tail then
         C.Buffer (N .. Size - 1) := [others => 0];
         Compress (C);
         N := 0;
      end if;
      C.Buffer (N .. Size - 1) := [others => 0];
      for I in 0 .. 7 loop
         C.Buffer (Size - 1 - I) := Byte (Shift_Right (Bits, 8 * I) and 16#FF#);
         if Tail = 16 then
            C.Buffer (Size - 9 - I) := Byte (Shift_Right (High, 8 * I) and 16#FF#);
         end if;
      end loop;
      Compress (C);
      for I in 0 .. Digest'Length - 1 loop
         Digest (Digest'First + I) :=
           (if C.Kind = SHA_256
            then Byte (Shift_Right (C.H32 (I / 4), 8 * (3 - I mod 4)) and 16#FF#)
            else Byte (Shift_Right (C.H64 (I / 8), 8 * (7 - I mod 8)) and 16#FF#));
      end loop;
      Wipe (C);
   end Finish;

   function Hash (Kind : Algorithm; Data : Byte_Array) return Byte_Array is
      C      : Context := Start (Kind);
      Result : Byte_Array (0 .. Digest_Length (Kind) - 1);
   begin
      Add (C, Data);
      Finish (C, Result);
      return Result;
   end Hash;

end Sigillum.SHA2;
