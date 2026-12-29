--  AES (FIPS 197), encryption only: AES-GCM never needs the inverse
--  cipher. 128- and 256-bit keys.
--
--  Constant time: the S-box is computed (an inverse in GF(2**8), then the
--  affine map), never looked up in a table indexed by a secret byte, so
--  the cache tells nothing of the key. This is slower than a table, and
--  safe.
package Sigillum.AES with SPARK_Mode is

   Block_Size : constant := 16;

   type Key_Schedule is private;

   procedure Expand (Key : Byte_Array; Schedule : out Key_Schedule)
   with Pre => Key'Length in 16 | 32;

   procedure Encrypt (Schedule : Key_Schedule; Input : Byte_Array; Output : out Byte_Array)
   with Pre => Input'Length = Block_Size and then Output'Length = Block_Size;

   procedure Wipe (Schedule : in out Key_Schedule);

private

   type Round_Keys is array (0 .. 15) of Byte_Array (0 .. 15);

   type Key_Schedule is record
      Rounds : Natural range 0 .. 14 := 0;   --  10 or 14 once expanded
      Keys   : Round_Keys := [others => [others => 0]];
   end record;

end Sigillum.AES;
