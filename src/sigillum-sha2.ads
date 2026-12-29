--  SHA-256, SHA-384 and SHA-512 (FIPS 180-4).
--
--  A hash is begun with Start, fed with Add as many times as wanted, and
--  ended with Finish; Hash does all three for data in one piece. A
--  context holds what it was fed, which may be a secret (HMAC's key is):
--  Finish wipes it, and Wipe does for one abandoned.
with Interfaces; use Interfaces;

package Sigillum.SHA2 with SPARK_Mode is

   type Algorithm is (SHA_256, SHA_384, SHA_512);

   Max_Digest : constant := 64;
   Max_Block  : constant := 128;

   subtype Digest_Size is Positive range 32 .. Max_Digest;
   subtype Block_Size is Positive range 64 .. Max_Block;

   Digest_Length : constant array (Algorithm) of Digest_Size := [SHA_256 => 32, SHA_384 => 48, SHA_512 => 64];
   Block_Length  : constant array (Algorithm) of Block_Size := [SHA_256 => 64, SHA_384 | SHA_512 => 128];

   type Context is private;

   function Algorithm_Of (C : Context) return Algorithm;

   function Start (Kind : Algorithm) return Context
   with Post => Algorithm_Of (Start'Result) = Kind;

   --  At most 2**61 - 1 bytes in all, far beyond any use here.
   procedure Add (C : in out Context; Data : Byte_Array)
   with Post => Algorithm_Of (C) = Algorithm_Of (C'Old);

   procedure Finish (C : in out Context; Digest : out Byte_Array)
   with Pre  => Digest'Length = Digest_Length (Algorithm_Of (C)),
        Post => Algorithm_Of (C) = Algorithm_Of (C'Old);

   procedure Wipe (C : in out Context)
   with Post => Algorithm_Of (C) = Algorithm_Of (C'Old);

   function Hash (Kind : Algorithm; Data : Byte_Array) return Byte_Array
   with Post => Hash'Result'First = 0 and then Hash'Result'Length = Digest_Length (Kind);

private

   type State_32 is array (0 .. 7) of Unsigned_32;
   type State_64 is array (0 .. 7) of Unsigned_64;

   type Context is record
      Kind   : Algorithm := SHA_256;
      H32    : State_32 := [others => 0];
      H64    : State_64 := [others => 0];
      Buffer : Byte_Array (0 .. Max_Block - 1) := [others => 0];
      Filled : Natural range 0 .. Max_Block - 1 := 0;   --  bytes waiting in Buffer
      Length : Unsigned_64 := 0;                          --  bytes added in all
   end record
   with Predicate => Filled < Block_Length (Kind);

   function Algorithm_Of (C : Context) return Algorithm is (C.Kind);

end Sigillum.SHA2;
