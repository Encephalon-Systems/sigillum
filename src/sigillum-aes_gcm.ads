--  AES-GCM (NIST SP 800-38D) with a 12-byte nonce and a 16-byte tag: TLS
--  1.3's TLS_AES_128_GCM_SHA256 (which every server has) and
--  TLS_AES_256_GCM_SHA384.
--
--  Open checks the tag first, in constant time, and decrypts only if it
--  is right. GHASH multiplies bit by bit with masks: no table indexed by
--  the secret.
package Sigillum.AES_GCM with SPARK_Mode is

   Nonce_Size : constant := 12;
   Tag_Size   : constant := 16;

   procedure Seal (Key, Nonce, Associated, Plain : Byte_Array; Cipher, Tag : out Byte_Array)
   with Pre => Key'Length in 16 | 32 and then Nonce'Length = Nonce_Size and then Tag'Length = Tag_Size
               and then Cipher'Length = Plain'Length and then Plain'Length <= 2**30
               and then Associated'Length <= 2**30;

   --  Ok is whether Tag is right; if not, Plain is all zeros.
   procedure Open (Key, Nonce, Associated, Cipher, Tag : Byte_Array; Plain : out Byte_Array; Ok : out Boolean)
   with Pre => Key'Length in 16 | 32 and then Nonce'Length = Nonce_Size and then Tag'Length = Tag_Size
               and then Cipher'Length = Plain'Length and then Cipher'Length <= 2**30
               and then Associated'Length <= 2**30;

end Sigillum.AES_GCM;
