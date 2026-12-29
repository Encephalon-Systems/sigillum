--  ChaCha20 (RFC 8439, 2.4): a stream cipher. The same call encrypts and
--  decrypts. A nonce must never be used twice with one key; TLS 1.3 makes
--  each record's nonce from its sequence number.
--
--  Constant time: additions, rotations and exclusive-or on the key, with
--  no branch or table looked up by a secret.
with Interfaces; use Interfaces;

package Sigillum.ChaCha20 with SPARK_Mode is

   Key_Size   : constant := 32;
   Nonce_Size : constant := 12;
   Block_Size : constant := 64;

   --  Output := Input xor the key stream from block Counter on. At most
   --  2**30 bytes: the counter never wraps.
   procedure Crypt (Key, Nonce : Byte_Array; Counter : Unsigned_32; Input : Byte_Array; Output : out Byte_Array)
   with Pre => Key'Length = Key_Size and then Nonce'Length = Nonce_Size
               and then Input'Length = Output'Length and then Input'Length <= 2**30
               and then Counter <= 2**32 - 1 - 2**24;

   --  One block of key stream (for Poly1305's key, block 0).
   procedure Block (Key, Nonce : Byte_Array; Counter : Unsigned_32; Output : out Byte_Array)
   with Pre => Key'Length = Key_Size and then Nonce'Length = Nonce_Size and then Output'Length = Block_Size;

end Sigillum.ChaCha20;
