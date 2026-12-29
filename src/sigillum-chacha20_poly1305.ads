--  ChaCha20-Poly1305 (RFC 8439, 2.8): authenticated encryption, one of
--  TLS 1.3's two record ciphers (TLS_CHACHA20_POLY1305_SHA256).
--
--  Seal encrypts and gives the tag; Open checks the tag first, in
--  constant time, and decrypts only if it is right: a forged record is
--  never turned into plain text.
with Sigillum.ChaCha20;
with Sigillum.Poly1305;

package Sigillum.ChaCha20_Poly1305 with SPARK_Mode is

   Key_Size   : constant := ChaCha20.Key_Size;
   Nonce_Size : constant := ChaCha20.Nonce_Size;
   Tag_Size   : constant := Poly1305.Tag_Size;

   procedure Seal (Key, Nonce, Associated, Plain : Byte_Array; Cipher, Tag : out Byte_Array)
   with Pre => Key'Length = Key_Size and then Nonce'Length = Nonce_Size and then Tag'Length = Tag_Size
               and then Cipher'Length = Plain'Length and then Plain'Length <= 2**30
               and then Associated'Length <= 2**30;

   --  Ok is whether Tag is right; if not, Plain is all zeros.
   procedure Open (Key, Nonce, Associated, Cipher, Tag : Byte_Array; Plain : out Byte_Array; Ok : out Boolean)
   with Pre => Key'Length = Key_Size and then Nonce'Length = Nonce_Size and then Tag'Length = Tag_Size
               and then Cipher'Length = Plain'Length and then Cipher'Length <= 2**30
               and then Associated'Length <= 2**30;

end Sigillum.ChaCha20_Poly1305;
