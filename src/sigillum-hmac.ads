--  HMAC (RFC 2104) over SHA-256, SHA-384 or SHA-512.
--
--  Start with the key, Add the message as many times as wanted, Finish
--  for the tag; MAC does all three. The key is kept only as two hash
--  states, which Finish and Wipe clear. Compare a tag with Sigillum.Same,
--  never with "=".
with Sigillum.SHA2; use Sigillum.SHA2;

package Sigillum.HMAC with SPARK_Mode is

   type Context is private;

   function Algorithm_Of (M : Context) return Algorithm;

   procedure Start (M : out Context; Kind : Algorithm; Key : Byte_Array)
   with Post => Algorithm_Of (M) = Kind;

   procedure Add (M : in out Context; Data : Byte_Array)
   with Post => Algorithm_Of (M) = Algorithm_Of (M'Old);

   procedure Finish (M : in out Context; Tag : out Byte_Array)
   with Pre  => Tag'Length = Digest_Length (Algorithm_Of (M)),
        Post => Algorithm_Of (M) = Algorithm_Of (M'Old);

   procedure Wipe (M : in out Context)
   with Post => Algorithm_Of (M) = Algorithm_Of (M'Old);

   function MAC (Kind : Algorithm; Key, Data : Byte_Array) return Byte_Array
   with Post => MAC'Result'First = 0 and then MAC'Result'Length = Digest_Length (Kind);

private

   type Context is record
      Inner, Outer : SHA2.Context;
   end record
   with Predicate => SHA2.Algorithm_Of (Inner) = SHA2.Algorithm_Of (Outer);

   function Algorithm_Of (M : Context) return Algorithm is (SHA2.Algorithm_Of (M.Inner));

end Sigillum.HMAC;
