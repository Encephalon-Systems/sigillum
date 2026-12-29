--  Sigillum ("a seal"): TLS 1.3 in SPARK, with every piece of its
--  cryptography written here, so that the whole of it can be read and
--  proved. Nothing is allocated: the caller gives every buffer.
--
--  The cryptography is in its own packages, usable alone:
--
--    Sigillum.SHA2    SHA-256, SHA-384 and SHA-512
--    Sigillum.HMAC    HMAC over them
--    Sigillum.HKDF    HKDF, the key derivation TLS 1.3 is built on
with Interfaces;

package Sigillum with SPARK_Mode, Pure is

   type Byte is new Interfaces.Unsigned_8;
   type Byte_Array is array (Natural range <>) of Byte;

   --  Whether A and B hold the same bytes, in a time that depends only on
   --  their length: for comparing a secret (a tag, a key's check), where
   --  stopping at the first difference would tell an attacker where it is.
   function Same (A, B : Byte_Array) return Boolean
   with Post => Same'Result =
     (A'Length = B'Length and then (for all I in 0 .. A'Length - 1 => A (A'First + I) = B (B'First + I)));

   --  Secret's bytes set to zero, by a call the compiler does not remove
   --  as a store nothing reads: for a key or a state no longer wanted.
   procedure Wipe (Secret : out Byte_Array)
   with Post => (for all B of Secret => B = 0);
   pragma No_Inline (Wipe);

end Sigillum;
