with Interfaces; use Interfaces;
with Sigillum.AES;

package body Sigillum.AES_GCM with SPARK_Mode is

   --  A field element of GF(2**128) as GCM writes it: bit 0 is the top bit
   --  of the first byte.
   type Element is record
      Hi, Lo : Unsigned_64 := 0;
   end record;

   function To_Element (Data : Byte_Array) return Element
   with Pre => Data'Length = 16
   is
      E : Element;
   begin
      for I in 0 .. 7 loop
         E.Hi := Shift_Left (E.Hi, 8) or Unsigned_64 (Data (Data'First + I));
         E.Lo := Shift_Left (E.Lo, 8) or Unsigned_64 (Data (Data'First + 8 + I));
      end loop;
      return E;
   end To_Element;

   --  X times Y (SP 800-38D, algorithm 1), with masks for the branches.
   function Times (X, Y : Element) return Element is
      Z    : Element;
      V    : Element := Y;
      Bit  : Unsigned_64;
      Mask : Unsigned_64;
   begin
      for I in 0 .. 127 loop
         Bit := (if I < 64 then Shift_Right (X.Hi, 63 - I) else Shift_Right (X.Lo, 127 - I)) and 1;
         Mask := 0 - Bit;
         Z.Hi := Z.Hi xor (V.Hi and Mask);
         Z.Lo := Z.Lo xor (V.Lo and Mask);
         Mask := 0 - (V.Lo and 1);
         V.Lo := Shift_Right (V.Lo, 1) or Shift_Left (V.Hi, 63);
         V.Hi := Shift_Right (V.Hi, 1) xor (16#E100_0000_0000_0000# and Mask);
      end loop;
      return Z;
   end Times;

   --  GHASH (H, A, C) xor E (K, J0): the tag.
   procedure Tag_Of (Schedule : AES.Key_Schedule; Nonce, Associated, Cipher : Byte_Array; Tag : out Byte_Array)
   with Pre => Nonce'Length = Nonce_Size and then Tag'Length = Tag_Size
               and then Cipher'Length <= 2**30 and then Associated'Length <= 2**30
   is
      Zero_Block : constant Byte_Array (0 .. 15) := [others => 0];
      H_Bytes    : Byte_Array (0 .. 15);
      J0         : Byte_Array (0 .. 15) := [others => 0];
      Mask_Bytes : Byte_Array (0 .. 15);
      H, X       : Element;

      procedure Absorb (Data : Byte_Array) is
         Block : Byte_Array (0 .. 15);
         Done  : Natural := 0;
         N     : Natural;
         B     : Element;
      begin
         while Done < Data'Length loop
            N := Natural'Min (16, Data'Length - Done);
            Block := [others => 0];
            Block (0 .. N - 1) := Data (Data'First + Done .. Data'First + Done + N - 1);
            B := To_Element (Block);
            X := Times ((X.Hi xor B.Hi, X.Lo xor B.Lo), H);
            Done := Done + N;
         end loop;
      end Absorb;

      Lengths : Byte_Array (0 .. 15) := [others => 0];
   begin
      Tag := [others => 0];
      AES.Encrypt (Schedule, Zero_Block, H_Bytes);
      H := To_Element (H_Bytes);
      X := (0, 0);
      Absorb (Associated);
      Absorb (Cipher);
      for I in 0 .. 7 loop
         Lengths (7 - I) := Byte (Shift_Right (Unsigned_64 (Associated'Length) * 8, 8 * I) and 16#FF#);
         Lengths (15 - I) := Byte (Shift_Right (Unsigned_64 (Cipher'Length) * 8, 8 * I) and 16#FF#);
      end loop;
      Absorb (Lengths);
      J0 (0 .. 11) := Nonce;
      J0 (15) := 1;
      AES.Encrypt (Schedule, J0, Mask_Bytes);
      for I in 0 .. 7 loop
         Tag (Tag'First + I) := Mask_Bytes (I) xor Byte (Shift_Right (X.Hi, 8 * (7 - I)) and 16#FF#);
         Tag (Tag'First + 8 + I) := Mask_Bytes (8 + I) xor Byte (Shift_Right (X.Lo, 8 * (7 - I)) and 16#FF#);
      end loop;
      Wipe (H_Bytes);
      Wipe (Mask_Bytes);
   end Tag_Of;

   --  Counter mode from J0 + 1.
   procedure Crypt (Schedule : AES.Key_Schedule; Nonce, Input : Byte_Array; Output : out Byte_Array)
   with Pre => Nonce'Length = Nonce_Size and then Output'Length = Input'Length and then Input'Length <= 2**30
   is
      Counter : Byte_Array (0 .. 15) := [others => 0];
      Stream  : Byte_Array (0 .. 15);
      Count   : Unsigned_32 := 2;
      Done    : Natural := 0;
      N       : Natural;
   begin
      Output := [others => 0];
      Counter (0 .. 11) := Nonce;
      while Done < Input'Length loop
         for I in 0 .. 3 loop
            Counter (15 - I) := Byte (Shift_Right (Count, 8 * I) and 16#FF#);
         end loop;
         AES.Encrypt (Schedule, Counter, Stream);
         N := Natural'Min (16, Input'Length - Done);
         for I in 0 .. N - 1 loop
            Output (Output'First + Done + I) := Input (Input'First + Done + I) xor Stream (I);
         end loop;
         Done := Done + N;
         Count := Count + 1;
      end loop;
      Wipe (Stream);
   end Crypt;

   procedure Seal (Key, Nonce, Associated, Plain : Byte_Array; Cipher, Tag : out Byte_Array) is
      Schedule : AES.Key_Schedule;
   begin
      AES.Expand (Key, Schedule);
      Crypt (Schedule, Nonce, Plain, Cipher);
      Tag_Of (Schedule, Nonce, Associated, Cipher, Tag);
      AES.Wipe (Schedule);
   end Seal;

   procedure Open (Key, Nonce, Associated, Cipher, Tag : Byte_Array; Plain : out Byte_Array; Ok : out Boolean) is
      Schedule : AES.Key_Schedule;
      Expected : Byte_Array (0 .. Tag_Size - 1);
   begin
      AES.Expand (Key, Schedule);
      Tag_Of (Schedule, Nonce, Associated, Cipher, Expected);
      Ok := Same (Expected, Tag);
      if Ok then
         Crypt (Schedule, Nonce, Cipher, Plain);
      else
         Plain := [others => 0];
      end if;
      AES.Wipe (Schedule);
   end Open;

end Sigillum.AES_GCM;
