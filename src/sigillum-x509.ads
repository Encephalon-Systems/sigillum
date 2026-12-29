--  X.509 certificates (RFC 5280): read, and checked as a chain from a
--  server's certificate to a trusted root, for a host name and a time.
--
--  Nothing is copied: a Certificate says where its parts are in the bytes
--  it was read from. A chain's certificates all lie in one buffer (TLS
--  sends them in one message), the roots in another.
--
--  Refused rather than guessed: SHA-1 and other weak signatures, RSA keys
--  below 2048 bits, unknown critical extensions, CAs constrained by name
--  (not checked yet, so not trusted), names compared other than byte for
--  byte, IP addresses as hosts (not yet).
package Sigillum.X509 with SPARK_Mode is

   type Signature_Kind is (RSA_SHA256, RSA_SHA384, RSA_SHA512, ECDSA_SHA256, ECDSA_SHA384, ECDSA_SHA512, Unsupported);
   type Key_Kind is (RSA_Key, EC_P256, EC_P384, Unsupported_Key);

   --  Bytes First .. Last of the buffer; empty when Last < First.
   type Span is record
      First : Byte_Index := 1;
      Last  : Integer range -1 .. Max_Index := 0;   --  First - 1 when empty
   end record;

   --  A moment as YYYYMMDDHHMMSS in UTC: 2026-12-28 18:00:00 is 20261228180000.
   type Time is range 0 .. 99_99_12_31_23_59_59;

   type Certificate is record
      Whole                 : Span;   --  the certificate's own bytes
      Signed                : Span;   --  what its issuer signed (tbsCertificate)
      Algorithm             : Signature_Kind := Unsupported;
      Signature             : Span;
      Issuer, Subject       : Span;   --  whole Names, compared byte for byte
      Not_Before, Not_After : Time := 0;
      Key                   : Key_Kind := Unsupported_Key;
      Key_Main              : Span;   --  RSA: the modulus; EC: the point
      Key_Exponent          : Span;   --  RSA: the exponent
      Key_Info              : Span;   --  the whole SubjectPublicKeyInfo
      Is_CA                 : Boolean := False;
      Path_Limit            : Integer := -1;   --  -1: none
      Has_Key_Usage         : Boolean := False;
      Signs_Data            : Boolean := False;   --  digitalSignature
      Signs_Certificates    : Boolean := False;   --  keyCertSign
      Has_Extended_Usage    : Boolean := False;
      For_Servers           : Boolean := False;   --  serverAuth or anyExtendedKeyUsage
      Names                 : Span;   --  subjectAltName's GeneralNames, inside
      Name_Constrained      : Boolean := False;
   end record;

   --  The certificate in Data (First .. Last), which must be exactly one.
   procedure Read (Data : Byte_Array; First, Last : Natural; C : out Certificate; Ok : out Boolean)
   with Pre => Data'Last < Integer'Last;

   --  Whether Host (lower case ASCII, no trailing dot) is one of C's DNS
   --  names; "*.example.com" stands for one whole leftmost label only.
   function Names_Host (Data : Byte_Array; C : Certificate; Host : String) return Boolean;

   --  Whether Child (in Child_Data) is signed by the key of Parent (in
   --  Parent_Data).
   function Signed_By
     (Child_Data : Byte_Array; Child : Certificate; Parent_Data : Byte_Array; Parent : Certificate) return Boolean;

   type Certificates is array (Positive range <>) of Certificate;

   type Verdict is
     (Trusted,
      Wrong_Host,         --  the server's certificate is for other names
      Expired,            --  the server's certificate is past its time
      Not_Yet_Valid,
      Not_For_Servers,    --  its usages do not allow a TLS server
      No_Path);           --  no chain of valid signatures reaches a trusted root

   --  Chain (1) is the server's certificate, the rest what it sent to help
   --  (in any order, some perhaps unused); Roots are trusted as they are.
   function Check
     (Chain_Data : Byte_Array; Chain : Certificates; Root_Data : Byte_Array; Roots : Certificates;
      Host : String; Now : Time) return Verdict
   with Pre => Chain'Length >= 1 and then Chain'Length <= 16;

end Sigillum.X509;
