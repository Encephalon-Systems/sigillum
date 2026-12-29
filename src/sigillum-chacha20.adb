package body Sigillum.ChaCha20 with SPARK_Mode is

   type State is array (0 .. 15) of Unsigned_32;

   procedure Clear (X : out State)
   with Post => (for all W of X => W = 0);
   pragma No_Inline (Clear);

   procedure Clear (X : out State) is
   begin
      X := [others => 0];
   end Clear;

   --  Four bytes from Data (At ..), least significant first.
   function Little_32 (Data : Byte_Array; At_Byte : Natural) return Unsigned_32 is
     (Unsigned_32 (Data (At_Byte)) or Shift_Left (Unsigned_32 (Data (At_Byte + 1)), 8)
      or Shift_Left (Unsigned_32 (Data (At_Byte + 2)), 16) or Shift_Left (Unsigned_32 (Data (At_Byte + 3)), 24))
   with Pre => At_Byte >= Data'First and then At_Byte <= Data'Last and then Data'Last - At_Byte >= 3;

   procedure Quarter (X : in out State; A, B, C, D : Natural)
   with Pre => A <= 15 and then B <= 15 and then C <= 15 and then D <= 15
   is
   begin
      X (A) := X (A) + X (B);  X (D) := Rotate_Left (X (D) xor X (A), 16);
      X (C) := X (C) + X (D);  X (B) := Rotate_Left (X (B) xor X (C), 12);
      X (A) := X (A) + X (B);  X (D) := Rotate_Left (X (D) xor X (A), 8);
      X (C) := X (C) + X (D);  X (B) := Rotate_Left (X (B) xor X (C), 7);
   end Quarter;

   procedure Block (Key, Nonce : Byte_Array; Counter : Unsigned_32; Output : out Byte_Array) is
      Start : State := [others => 0];
      X     : State;
   begin
      Start (0 .. 3) := [16#6170_7865#, 16#3320_646E#, 16#7962_2D32#, 16#6B20_6574#];   --  "expand 32-byte k"
      for I in 0 .. 7 loop
         Start (4 + I) := Little_32 (Key, Key'First + 4 * I);
      end loop;
      Start (12) := Counter;
      for I in 0 .. 2 loop
         Start (13 + I) := Little_32 (Nonce, Nonce'First + 4 * I);
      end loop;
      X := Start;
      for Round in 1 .. 10 loop
         Quarter (X, 0, 4, 8, 12);
         Quarter (X, 1, 5, 9, 13);
         Quarter (X, 2, 6, 10, 14);
         Quarter (X, 3, 7, 11, 15);
         Quarter (X, 0, 5, 10, 15);
         Quarter (X, 1, 6, 11, 12);
         Quarter (X, 2, 7, 8, 13);
         Quarter (X, 3, 4, 9, 14);
      end loop;
      Output := [others => 0];
      for I in 0 .. 15 loop
         declare
            W : constant Unsigned_32 := X (I) + Start (I);
         begin
            for J in 0 .. 3 loop
               Output (Output'First + 4 * I + J) := Byte (Shift_Right (W, 8 * J) and 16#FF#);
            end loop;
         end;
      end loop;
      Clear (X);
      Clear (Start);
   end Block;

   procedure Crypt (Key, Nonce : Byte_Array; Counter : Unsigned_32; Input : Byte_Array; Output : out Byte_Array) is
      Stream : Byte_Array (0 .. Block_Size - 1);
      Done   : Natural := 0;
      N      : Unsigned_32 := Counter;
   begin
      Output := [others => 0];
      while Done < Input'Length loop
         pragma Loop_Invariant (Done mod Block_Size = 0 and then N = Counter + Unsigned_32 (Done / Block_Size));
         Block (Key, Nonce, N, Stream);
         for I in 0 .. Natural'Min (Block_Size, Input'Length - Done) - 1 loop
            Output (Output'First + Done + I) := Input (Input'First + Done + I) xor Stream (I);
         end loop;
         Done := Done + Natural'Min (Block_Size, Input'Length - Done);
         N := N + 1;
      end loop;
      Wipe (Stream);
   end Crypt;

end Sigillum.ChaCha20;
