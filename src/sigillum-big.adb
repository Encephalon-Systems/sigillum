package body Sigillum.Big with SPARK_Mode is

   function From_Bytes (Data : Byte_Array) return Number is
      N : Number := Zero;
   begin
      for I in 0 .. Data'Length - 1 loop
         declare
            B : constant Byte := Data (Data'Last - I);   --  I-th byte from the least
         begin
            N (I / 4) := N (I / 4) or Shift_Left (Unsigned_32 (B), 8 * (I mod 4));
         end;
      end loop;
      return N;
   end From_Bytes;

   procedure To_Bytes (N : Number; Output : out Byte_Array; Fits : out Boolean) is
   begin
      Output := [others => 0];
      for I in 0 .. Output'Length - 1 loop
         Output (Output'Last - I) := Byte (Shift_Right (N (I / 4), 8 * (I mod 4)) and 16#FF#);
      end loop;
      Fits := Bit_Length (N) <= 8 * Output'Length;
   end To_Bytes;

   function "<" (A, B : Number) return Boolean is
   begin
      for I in reverse Number'Range loop
         if A (I) /= B (I) then
            return A (I) < B (I);
         end if;
      end loop;
      return False;
   end "<";

   function Bit_Length (N : Number) return Natural is
   begin
      for I in reverse Number'Range loop
         if N (I) /= 0 then
            for B in reverse 0 .. 31 loop
               if (Shift_Right (N (I), B) and 1) = 1 then
                  return 32 * I + B + 1;
               end if;
            end loop;
         end if;
      end loop;
      return 0;
   end Bit_Length;

   --  A - B, and whether it borrowed (A < B).
   procedure Sub (A, B : Number; Result : out Number; Borrow : out Boolean) is
      C : Unsigned_64 := 0;   --  the borrow, 0 or 1
      D : Unsigned_64;
   begin
      Result := Zero;
      for I in Number'Range loop
         D := Unsigned_64 (A (I)) - Unsigned_64 (B (I)) - C;
         Result (I) := Unsigned_32 (D and 16#FFFF_FFFF#);
         C := (if Unsigned_64 (A (I)) < Unsigned_64 (B (I)) + C then 1 else 0);
      end loop;
      Borrow := C = 1;
   end Sub;

   --  A + B, and the carry out of the top limb.
   procedure Sum (A, B : Number; Result : out Number; Carry : out Boolean) is
      C : Unsigned_64 := 0;
      S : Unsigned_64;
   begin
      Result := Zero;
      for I in Number'Range loop
         S := Unsigned_64 (A (I)) + Unsigned_64 (B (I)) + C;
         Result (I) := Unsigned_32 (S and 16#FFFF_FFFF#);
         C := Shift_Right (S, 32);
      end loop;
      Carry := C = 1;
   end Sum;

   function Add (M : Modulus; A, B : Number) return Number is
      S, D  : Number;
      Carry : Boolean;
      Borrow : Boolean;
   begin
      Sum (A, B, S, Carry);
      Sub (S, M.N, D, Borrow);
      return (if Carry or else not Borrow then D else S);
   end Add;

   function Subtract (M : Modulus; A, B : Number) return Number is
      D, S   : Number;
      Borrow : Boolean;
      Carry  : Boolean;
   begin
      Sub (A, B, D, Borrow);
      if Borrow then
         Sum (D, M.N, S, Carry);   --  the carry wraps back to a value below M
         return S;
      end if;
      return D;
   end Subtract;

   function Reduce_Once (M : Modulus; N : Number) return Number is
      D      : Number;
      Borrow : Boolean;
   begin
      Sub (N, M.N, D, Borrow);
      return (if Borrow then N else D);
   end Reduce_Once;

   --  A * B / R mod N (CIOS: Koc, Acar and Kaliski, 1996).
   function Form_Multiply (M : Modulus; A, B : Number) return Number is
      S : constant Positive := M.Size;
      T : array (0 .. Max_Limbs + 1) of Unsigned_64 := [others => 0];   --  each below 2**32
      C : Unsigned_64;
      Q : Unsigned_32;
      R : Number := Zero;
      D : Number;
      Borrow : Boolean;
   begin
      for I in 0 .. S - 1 loop
         C := 0;
         for J in 0 .. S - 1 loop
            C := T (J) + Unsigned_64 (A (J)) * Unsigned_64 (B (I)) + C;
            T (J) := C and 16#FFFF_FFFF#;
            C := Shift_Right (C, 32);
         end loop;
         C := T (S) + C;
         T (S) := C and 16#FFFF_FFFF#;
         T (S + 1) := Shift_Right (C, 32);

         Q := Unsigned_32 (T (0) and 16#FFFF_FFFF#) * M.N_Prime;
         C := T (0) + Unsigned_64 (Q) * Unsigned_64 (M.N (0));
         C := Shift_Right (C, 32);
         for J in 1 .. S - 1 loop
            C := T (J) + Unsigned_64 (Q) * Unsigned_64 (M.N (J)) + C;
            T (J - 1) := C and 16#FFFF_FFFF#;
            C := Shift_Right (C, 32);
         end loop;
         C := T (S) + C;
         T (S - 1) := C and 16#FFFF_FFFF#;
         T (S) := T (S + 1) + Shift_Right (C, 32);
      end loop;
      for J in 0 .. S - 1 loop
         R (J) := Unsigned_32 (T (J) and 16#FFFF_FFFF#);   --  below 2**32 already: the mask is for the prover
      end loop;
      --  The result is below 2 * N; T (S) is its bit above the limbs.
      if S < Max_Limbs then
         R (S) := Unsigned_32 (T (S) and 16#FFFF_FFFF#);   --  0 or 1: the mask is for the prover
         Sub (R, M.N, D, Borrow);
         return (if Borrow then R else D);
      else
         Sub (R, M.N, D, Borrow);
         return (if T (S) = 0 and then Borrow then R else D);
      end if;
   end Form_Multiply;

   procedure Prepare (M : out Modulus; N : Number; Ok : out Boolean) is
      Bits : constant Natural := Bit_Length (N);
      X    : Unsigned_32 := 1;
      Acc  : Number;
   begin
      M := (others => <>);
      Ok := (N (0) and 1) = 1 and then Bits >= 2 and then not (N < [0 => 3, others => 0]);
      if not Ok then
         return;
      end if;
      M.N := N;
      M.Size := (Bits + 31) / 32;
      --  -1 / N mod 2**32, by Newton's iteration (each step doubles the bits).
      for I in 1 .. 5 loop
         X := X * (2 - N (0) * X);
      end loop;
      M.N_Prime := 0 - X;
      --  R**2 mod N: 1 doubled 2 * 32 * Size times, reduced at each step.
      Acc := One;
      for I in 1 .. 64 * M.Size loop
         declare
            Doubled : Number;
            Carry   : Boolean;
         begin
            Sum (Acc, Acc, Doubled, Carry);
            if Carry then
               declare
                  Borrow : Boolean;
               begin
                  Sub (Doubled, M.N, Acc, Borrow);   --  2**4096 + Doubled - N, which wraps to the answer
               end;
            else
               Acc := Reduce_Once (M, Doubled);
            end if;
         end;
      end loop;
      M.R_Square := Acc;
   end Prepare;

   function To_Form (M : Modulus; A : Number) return Number is (Form_Multiply (M, A, M.R_Square));
   function From_Form (M : Modulus; A : Number) return Number is (Form_Multiply (M, A, One));

   function Multiply (M : Modulus; A, B : Number) return Number is
     (Form_Multiply (M, Form_Multiply (M, A, B), M.R_Square));

   function Power (M : Modulus; Base : Number; Exponent : Byte_Array) return Number is
      B : constant Number := To_Form (M, Base);
      R : Number := To_Form (M, One);
   begin
      for E of Exponent loop
         for Bit in reverse 0 .. 7 loop
            R := Form_Multiply (M, R, R);
            if (Shift_Right (Unsigned_8 (E), Bit) and 1) = 1 then
               R := Form_Multiply (M, R, B);
            end if;
         end loop;
      end loop;
      return From_Form (M, R);
   end Power;

   function Inverse (M : Modulus; A : Number) return Number is
      Two       : constant Number := [0 => 2, others => 0];
      Exponent  : Number;
      Borrow    : Boolean;
      E_Bytes   : Byte_Array (0 .. 4 * M.Size - 1);
      Fits      : Boolean;
   begin
      Sub (M.N, Two, Exponent, Borrow);
      To_Bytes (Exponent, E_Bytes, Fits);
      return Power (M, A, E_Bytes);
   end Inverse;

end Sigillum.Big;
