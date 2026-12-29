--  PEM (RFC 7468): certificates as Base64 between BEGIN and END lines, as
--  the system keeps its trusted roots (/etc/ssl/certs/ca-certificates.crt).
package Sigillum.PEM with SPARK_Mode is

   --  The next "CERTIFICATE" block in Text from From on, decoded into
   --  Output (1 .. Length); From moves past it. Found is False when there
   --  is none left; a block that is not clean Base64, or larger than
   --  Output, is skipped.
   procedure Next_Certificate
     (Text : String; From : in out Positive; Output : out Byte_Array; Length : out Natural; Found : out Boolean)
   with Pre => Output'First = 1 and then Output'Last < Natural'Last / 2 and then Text'Last < Positive'Last - 64
               and then From >= Text'First;

end Sigillum.PEM;
