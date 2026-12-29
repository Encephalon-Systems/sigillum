--  HKDF (RFC 5869): a key drawn out of a secret, and keys drawn out of
--  that one. TLS 1.3 derives every key it uses this way (RFC 8446, 7.1).
with Sigillum.SHA2; use Sigillum.SHA2;

package Sigillum.HKDF with SPARK_Mode is

   --  A key of Digest_Length (Kind) bytes from Secret. An empty Salt is
   --  the same as one of zero bytes, as the RFC says.
   function Extract (Kind : Algorithm; Salt, Secret : Byte_Array) return Byte_Array
   with Post => Extract'Result'First = 0 and then Extract'Result'Length = Digest_Length (Kind);

   --  Output'Length bytes from Key (an Extract), for the purpose Info names.
   procedure Expand (Kind : Algorithm; Key, Info : Byte_Array; Output : out Byte_Array)
   with Pre => Output'Length <= 255 * Digest_Length (Kind);

end Sigillum.HKDF;
