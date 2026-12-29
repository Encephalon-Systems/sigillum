package body Sigillum.HMAC with SPARK_Mode is

   procedure Start (M : out Context; Kind : Algorithm; Key : Byte_Array) is
      Size : constant Block_Size := Block_Length (Kind);
      K    : Byte_Array (0 .. Max_Block - 1) := [others => 0];   --  the key, padded or hashed
      Pad  : Byte_Array (0 .. Max_Block - 1) := [others => 0];
   begin
      if Key'Length > Size then
         K (0 .. Digest_Length (Kind) - 1) := Hash (Kind, Key);
      else
         K (0 .. Key'Length - 1) := Key;
      end if;
      M := (Inner => Start (Kind), Outer => Start (Kind));
      for I in 0 .. Size - 1 loop
         Pad (I) := K (I) xor 16#36#;
      end loop;
      Add (M.Inner, Pad (0 .. Size - 1));
      for I in 0 .. Size - 1 loop
         Pad (I) := K (I) xor 16#5C#;
      end loop;
      Add (M.Outer, Pad (0 .. Size - 1));
      Wipe (K);
      Wipe (Pad);
   end Start;

   procedure Add (M : in out Context; Data : Byte_Array) is
   begin
      Add (M.Inner, Data);
   end Add;

   procedure Finish (M : in out Context; Tag : out Byte_Array) is
      Size      : constant Digest_Size := Digest_Length (Algorithm_Of (M));
      Inner_Tag : Byte_Array (0 .. Size - 1);
   begin
      Finish (M.Inner, Inner_Tag);
      Add (M.Outer, Inner_Tag);
      Finish (M.Outer, Tag);
      Wipe (Inner_Tag);
   end Finish;

   procedure Wipe (M : in out Context) is
   begin
      Wipe (M.Inner);
      Wipe (M.Outer);
   end Wipe;

   function MAC (Kind : Algorithm; Key, Data : Byte_Array) return Byte_Array is
      M      : Context;
      Result : Byte_Array (0 .. Digest_Length (Kind) - 1);
   begin
      Start (M, Kind, Key);
      Add (M, Data);
      Finish (M, Result);
      return Result;
   end MAC;

end Sigillum.HMAC;
