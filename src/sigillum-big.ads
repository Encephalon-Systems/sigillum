--  Whole numbers up to 4096 bits, and arithmetic modulo an odd number by
--  Montgomery's method: for checking signatures (RSA, ECDSA).
--
--  NOT constant time: it branches on the values. Use it only on public
--  values (keys, signatures, certificates), never on a secret.
with Interfaces; use Interfaces;

package Sigillum.Big with SPARK_Mode is

   Max_Limbs : constant := 128;   --  4096 bits
   Max_Bytes : constant := 4 * Max_Limbs;

   --  32-bit limbs, least significant first.
   type Number is array (0 .. Max_Limbs - 1) of Unsigned_32;

   Zero : constant Number := [others => 0];
   One  : constant Number := [0 => 1, others => 0];

   --  Big-endian bytes, as certificates and signatures write numbers.
   function From_Bytes (Data : Byte_Array) return Number
   with Pre => Data'Length <= Max_Bytes;

   --  N in Output'Length big-endian bytes; Fits is whether it was enough.
   procedure To_Bytes (N : Number; Output : out Byte_Array; Fits : out Boolean)
   with Pre => Output'Length <= Max_Bytes;

   function "<" (A, B : Number) return Boolean;
   function Is_Zero (N : Number) return Boolean is (for all L of N => L = 0);
   function Bit_Length (N : Number) return Natural
   with Post => Bit_Length'Result <= 32 * Max_Limbs;

   --  An odd modulus, ready for arithmetic.
   type Modulus is private;

   function Ready (M : Modulus) return Boolean;
   function Value (M : Modulus) return Number;

   --  Ok is False if N is even or less than 3.
   procedure Prepare (M : out Modulus; N : Number; Ok : out Boolean)
   with Post => Ready (M) = Ok;

   --  A * B mod M, A + B mod M, A - B mod M; A and B below M.
   function Multiply (M : Modulus; A, B : Number) return Number with Pre => Ready (M);
   function Add (M : Modulus; A, B : Number) return Number with Pre => Ready (M);
   function Subtract (M : Modulus; A, B : Number) return Number with Pre => Ready (M);

   --  Base ** Exponent mod M; Exponent big-endian bytes; Base below M.
   function Power (M : Modulus; Base : Number; Exponent : Byte_Array) return Number
   with Pre => Ready (M) and then Exponent'Length <= Max_Bytes;

   --  1 / A mod M, for a prime M: A ** (M - 2). A is not 0.
   function Inverse (M : Modulus; A : Number) return Number with Pre => Ready (M);

   --  N mod M, for any N below 2 * M (one subtraction at most).
   function Reduce_Once (M : Modulus; N : Number) return Number with Pre => Ready (M);

   --  Montgomery form, for many multiplications in a row (elliptic curves):
   --  To_Form (A) is A * R mod M; Form_Multiply (A, B) is A * B / R mod M.
   function To_Form (M : Modulus; A : Number) return Number with Pre => Ready (M);
   function From_Form (M : Modulus; A : Number) return Number with Pre => Ready (M);
   function Form_Multiply (M : Modulus; A, B : Number) return Number with Pre => Ready (M);

private

   type Modulus is record
      N        : Number := Zero;
      Size     : Natural range 0 .. Max_Limbs := 0;   --  limbs in use, 0 until prepared
      N_Prime  : Unsigned_32 := 0;                    --  -1 / N mod 2**32
      R_Square : Number := Zero;                      --  R**2 mod N, R = 2**(32 * Size)
   end record;

   function Ready (M : Modulus) return Boolean is (M.Size > 0);
   function Value (M : Modulus) return Number is (M.N);

end Sigillum.Big;
