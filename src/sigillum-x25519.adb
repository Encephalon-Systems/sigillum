with Interfaces; use Interfaces;

package body Sigillum.X25519 with SPARK_Mode is

   --  A number modulo p = 2**255 - 19, as 16 limbs of 16 bits, least
   --  first. Limbs may run past 16 bits (and below zero) between carries.
   type Field is array (0 .. 15) of Integer_64;

   Zero : constant Field := [others => 0];
   One  : constant Field := [0 => 1, others => 0];
   A24  : constant Field := [0 => 16#DB41#, 1 => 1, others => 0];   --  121665

   procedure Clear (X : out Field)
   with Post => (for all L of X => L = 0);
   pragma No_Inline (Clear);

   procedure Clear (X : out Field) is
   begin
      X := Zero;
   end Clear;

   --  Floor (X / 2**16), by an offset that makes the division exact for
   --  negatives too, with no branch on the sign.
   function Floor_16 (X : Integer_64) return Integer_64 is ((X + 2**62) / 2**16 - 2**46);

   --  Each limb back to 16 bits, the carry out of the top folded in as 38
   --  (2**256 = 38 modulo p).
   procedure Carry (O : in out Field) is
      C : Integer_64;
   begin
      for I in 0 .. 15 loop
         C := Floor_16 (O (I));
         O (I) := O (I) - C * 2**16;
         if I < 15 then
            O (I + 1) := O (I + 1) + C;
         else
            O (0) := O (0) + 38 * C;
         end if;
      end loop;
   end Carry;

   --  P and Q exchanged when Bit is 1, kept when 0: by arithmetic.
   procedure Swap (P, Q : in out Field; Bit : Integer_64) is
      T : Integer_64;
   begin
      for I in 0 .. 15 loop
         T := (Q (I) - P (I)) * Bit;
         P (I) := P (I) + T;
         Q (I) := Q (I) - T;
      end loop;
   end Swap;

   function "+" (A, B : Field) return Field is ([for I in 0 .. 15 => A (I) + B (I)]);
   function "-" (A, B : Field) return Field is ([for I in 0 .. 15 => A (I) - B (I)]);

   function "*" (A, B : Field) return Field is
      T : array (0 .. 30) of Integer_64 := [others => 0];
      O : Field;
   begin
      for I in 0 .. 15 loop
         for J in 0 .. 15 loop
            T (I + J) := T (I + J) + A (I) * B (J);
         end loop;
      end loop;
      for I in 0 .. 14 loop
         T (I) := T (I) + 38 * T (I + 16);
      end loop;
      O := Field (T (0 .. 15));
      Carry (O);
      Carry (O);
      return O;
   end "*";

   --  A**(p - 2), which is 1 / A: p - 2 = 2**255 - 21, whose bits are all
   --  ones but bits 2 and 4. The exponent is public, so it may branch.
   function Inverse (A : Field) return Field is
      C : Field := A;
   begin
      for Bit in reverse 0 .. 253 loop
         C := C * C;
         if Bit /= 2 and then Bit /= 4 then
            C := C * A;
         end if;
      end loop;
      return C;
   end Inverse;

   procedure Pack (N : Field; Output : out Byte_Array)
   with Pre => Output'Length = 32
   is
      T    : Field;
      M    : Field := Zero;
      B    : Integer_64;
   begin
      T := N;
      Carry (T);
      Carry (T);
      Carry (T);
      --  Twice: subtract p, and keep the difference if it did not borrow.
      for Round in 1 .. 2 loop
         M (0) := T (0) - 16#FFED#;
         for I in 1 .. 14 loop
            M (I) := T (I) - 16#FFFF# - (Floor_16 (M (I - 1)) mod 2);
            M (I - 1) := M (I - 1) mod 2**16;
         end loop;
         M (15) := T (15) - 16#7FFF# - (Floor_16 (M (14)) mod 2);
         B := Floor_16 (M (15)) mod 2;   --  1 if it borrowed
         M (14) := M (14) mod 2**16;
         Swap (T, M, 1 - B);
      end loop;
      Output := [others => 0];
      for I in 0 .. 15 loop
         Output (Output'First + 2 * I) := Byte (T (I) mod 256);
         Output (Output'First + 2 * I + 1) := Byte ((T (I) / 256) mod 256);
      end loop;
      Clear (T);
      Clear (M);
   end Pack;

   function Unpack (Data : Byte_Array) return Field
   with Pre => Data'Length = 32
   is
      O : Field;
   begin
      for I in 0 .. 15 loop
         O (I) := Integer_64 (Data (Data'First + 2 * I)) + Integer_64 (Data (Data'First + 2 * I + 1)) * 256;
      end loop;
      O (15) := O (15) mod 2**15;   --  the top bit is ignored (RFC 7748, 5)
      return O;
   end Unpack;

   procedure Multiply (Scalar, U : Byte_Array; Result : out Byte_Array) is
      Z          : Byte_Array (0 .. 31) := Scalar;
      X          : constant Field := Unpack (U);
      A, B, C, D : Field;
      E, F       : Field;
      Bit        : Integer_64;
   begin
      --  The scalar clamped (RFC 7748, 5): a multiple of 8, with its top bit
      --  cleared and the next one set.
      Z (0) := Z (0) and 248;
      Z (31) := (Z (31) and 127) or 64;
      A := One;
      B := X;
      C := Zero;
      D := One;
      for I in reverse 0 .. 254 loop
         Bit := Integer_64 (Shift_Right (Unsigned_8 (Z (I / 8)), I mod 8) and 1);
         Swap (A, B, Bit);
         Swap (C, D, Bit);
         E := A + C;
         A := A - C;
         C := B + D;
         B := B - D;
         D := E * E;
         F := A * A;
         A := C * A;
         C := B * E;
         E := A + C;
         A := A - C;
         B := A * A;
         C := D - F;
         A := C * A24;
         A := A + D;
         C := C * A;
         A := D * F;
         D := B * X;
         B := E * E;
         Swap (A, B, Bit);
         Swap (C, D, Bit);
      end loop;
      Pack (A * Inverse (C), Result);
      Wipe (Z);
      Clear (A);
      Clear (B);
      Clear (C);
      Clear (D);
      Clear (E);
      Clear (F);
   end Multiply;

   procedure Public_Key (Secret : Byte_Array; Public : out Byte_Array) is
      Base : constant Byte_Array (0 .. 31) := [0 => 9, others => 0];
   begin
      Multiply (Secret, Base, Public);
   end Public_Key;

   procedure Shared (Secret, Their_Public : Byte_Array; Result : out Byte_Array; Ok : out Boolean) is
      Zeros : constant Byte_Array (0 .. 31) := [others => 0];
   begin
      Multiply (Secret, Their_Public, Result);
      Ok := not Same (Result, Zeros);
   end Shared;

end Sigillum.X25519;
