--  ECDSA signatures, checked (FIPS 186-5, SEC 1) on the curves P-256 and
--  P-384, as certificates and TLS 1.3 (ecdsa_secp256r1_sha256,
--  ecdsa_secp384r1_sha384) use them.
--
--  Only checking: Sigillum never signs with ECDSA, so no secret passes
--  through here and the arithmetic need not be constant time.
with Sigillum.SHA2;

package Sigillum.ECDSA with SPARK_Mode is

   type Curve is (P_256, P_384);

   --  Whether Signature (DER: a SEQUENCE of the INTEGERs r and s) is the
   --  signature of Message, hashed here with Hash, by Public_Key (an
   --  uncompressed point: 4, then x and y). A key not on the curve, or a
   --  signature not in strict DER, is refused.
   function Verify
     (On : Curve; Public_Key : Byte_Array; Hash : SHA2.Algorithm; Message, Signature : Byte_Array) return Boolean;

end Sigillum.ECDSA;
