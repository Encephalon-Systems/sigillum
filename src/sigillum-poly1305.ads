--  Poly1305 (RFC 8439, 2.5): a one-time authenticator. Its key must be
--  used for one message only; ChaCha20-Poly1305 draws a new one for each.
--
--  Constant time: the arithmetic is on 26-bit limbs in 64-bit products,
--  and the final reduction chooses by a mask, never by a branch.
with Interfaces; use Interfaces;

package Sigillum.Poly1305 with SPARK_Mode is

   Key_Size : constant := 32;
   Tag_Size : constant := 16;

   type Context is private;

   procedure Start (M : out Context; Key : Byte_Array)
   with Pre => Key'Length = Key_Size;

   procedure Add (M : in out Context; Data : Byte_Array);

   procedure Finish (M : in out Context; Tag : out Byte_Array)
   with Pre => Tag'Length = Tag_Size;

   function MAC (Key, Data : Byte_Array) return Byte_Array
   with Pre  => Key'Length = Key_Size,
        Post => MAC'Result'First = 0 and then MAC'Result'Length = Tag_Size;

private

   type Limbs is array (0 .. 4) of Unsigned_32;

   type Context is record
      R, H    : Limbs := [others => 0];          --  the key's half r, the sum so far
      Pad     : Byte_Array (0 .. 15) := [others => 0];   --  the key's half s
      Buffer  : Byte_Array (0 .. 15) := [others => 0];
      Filled  : Natural range 0 .. 15 := 0;
   end record;

end Sigillum.Poly1305;
