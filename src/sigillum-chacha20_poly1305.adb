package body Sigillum.ChaCha20_Poly1305 with SPARK_Mode is

   Zeros : constant Byte_Array (0 .. 15) := [others => 0];

   --  Poly1305 over the associated data and the cipher text, each padded to
   --  16 bytes, then both lengths (RFC 8439, 2.8).
   procedure Tag_Of (Key, Nonce, Associated, Cipher : Byte_Array; Tag : out Byte_Array)
   with Pre => Key'Length = Key_Size and then Nonce'Length = Nonce_Size and then Tag'Length = Tag_Size
               and then Cipher'Length <= 2**30 and then Associated'Length <= 2**30
   is
      One_Time : Byte_Array (0 .. ChaCha20.Block_Size - 1);
      M        : Poly1305.Context;
      Lengths  : Byte_Array (0 .. 15) := [others => 0];
   begin
      ChaCha20.Block (Key, Nonce, 0, One_Time);
      Poly1305.Start (M, One_Time (0 .. 31));
      Wipe (One_Time);
      Poly1305.Add (M, Associated);
      Poly1305.Add (M, Zeros (0 .. (16 - Associated'Length mod 16) mod 16 - 1));
      Poly1305.Add (M, Cipher);
      Poly1305.Add (M, Zeros (0 .. (16 - Cipher'Length mod 16) mod 16 - 1));
      for I in 0 .. 3 loop
         Lengths (I) := Byte ((Associated'Length / 256**I) mod 256);
         Lengths (8 + I) := Byte ((Cipher'Length / 256**I) mod 256);
      end loop;
      Poly1305.Add (M, Lengths);
      Poly1305.Finish (M, Tag);
   end Tag_Of;

   procedure Seal (Key, Nonce, Associated, Plain : Byte_Array; Cipher, Tag : out Byte_Array) is
   begin
      ChaCha20.Crypt (Key, Nonce, 1, Plain, Cipher);
      Tag_Of (Key, Nonce, Associated, Cipher, Tag);
   end Seal;

   procedure Open (Key, Nonce, Associated, Cipher, Tag : Byte_Array; Plain : out Byte_Array; Ok : out Boolean) is
      Expected : Byte_Array (0 .. Tag_Size - 1);
   begin
      Tag_Of (Key, Nonce, Associated, Cipher, Expected);
      Ok := Same (Expected, Tag);
      if Ok then
         ChaCha20.Crypt (Key, Nonce, 1, Cipher, Plain);
      else
         Plain := [others => 0];
      end if;
   end Open;

end Sigillum.ChaCha20_Poly1305;
