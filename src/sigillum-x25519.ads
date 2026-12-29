--  X25519 (RFC 7748): Diffie-Hellman over Curve25519, TLS 1.3's usual key
--  exchange. Each side makes a secret of 32 random bytes, sends its public
--  key, and gets the same shared secret from the other's.
--
--  Constant time: a Montgomery ladder over 16 limbs of 16 bits; the
--  secret's bits choose between values by arithmetic, never by a branch
--  or an index.
package Sigillum.X25519 with SPARK_Mode is

   Key_Size : constant := 32;

   procedure Public_Key (Secret : Byte_Array; Public : out Byte_Array)
   with Pre => Secret'Length = Key_Size and then Public'Length = Key_Size;

   --  Ok is False when the result is all zeros, which a hostile peer's
   --  "public key" of small order gives; RFC 8446 (7.4.2) says refuse it.
   procedure Shared (Secret, Their_Public : Byte_Array; Result : out Byte_Array; Ok : out Boolean)
   with Pre => Secret'Length = Key_Size and then Their_Public'Length = Key_Size and then Result'Length = Key_Size;

   --  The bare function of RFC 7748, 5: Scalar times the point U.
   procedure Multiply (Scalar, U : Byte_Array; Result : out Byte_Array)
   with Pre => Scalar'Length = Key_Size and then U'Length = Key_Size and then Result'Length = Key_Size;

end Sigillum.X25519;
