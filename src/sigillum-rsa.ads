--  RSA signatures, checked (RFC 8017): PKCS #1 v1.5, which certificates
--  are signed with, and PSS, which TLS 1.3 requires for its own signatures
--  (rsa_pss_rsae_*, salt as long as the hash).
--
--  Only checking: Sigillum never signs with RSA. A key of 2048 to 4096
--  bits is accepted, an exponent of 3 to 2**32 - 1.
with Sigillum.SHA2;

package Sigillum.RSA with SPARK_Mode is

   type Scheme is (PKCS1, PSS);

   --  Whether Signature is Modulus's owner's signature of Message, which is
   --  hashed here with Hash. Modulus and Exponent are big-endian bytes, as
   --  in a certificate.
   function Verify
     (Modulus, Exponent : Byte_Array; Kind : Scheme; Hash : SHA2.Algorithm; Message, Signature : Byte_Array)
      return Boolean;

end Sigillum.RSA;
