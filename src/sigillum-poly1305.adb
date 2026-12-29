package body Sigillum.Poly1305 with SPARK_Mode is

   Mask_26 : constant := 16#3FF_FFFF#;

   procedure Clear (X : out Limbs)
   with Post => (for all W of X => W = 0);
   pragma No_Inline (Clear);

   procedure Clear (X : out Limbs) is
   begin
      X := [others => 0];
   end Clear;

   function Little_32 (Data : Byte_Array; At_Byte : Natural) return Unsigned_32 is
     (Unsigned_32 (Data (At_Byte)) or Shift_Left (Unsigned_32 (Data (At_Byte + 1)), 8)
      or Shift_Left (Unsigned_32 (Data (At_Byte + 2)), 16) or Shift_Left (Unsigned_32 (Data (At_Byte + 3)), 24))
   with Pre => At_Byte >= Data'First and then At_Byte <= Data'Last and then Data'Last - At_Byte >= 3;

   procedure Start (M : out Context; Key : Byte_Array) is
      F : constant Natural := Key'First;
   begin
      M := (others => <>);
      --  r, clamped (RFC 8439, 2.5.1), in 26-bit limbs.
      M.R (0) := Little_32 (Key, F) and 16#3FF_FFFF#;
      M.R (1) := Shift_Right (Little_32 (Key, F + 3), 2) and 16#3FF_FF03#;
      M.R (2) := Shift_Right (Little_32 (Key, F + 6), 4) and 16#3FF_C0FF#;
      M.R (3) := Shift_Right (Little_32 (Key, F + 9), 6) and 16#3F0_3FFF#;
      M.R (4) := Shift_Right (Little_32 (Key, F + 12), 8) and 16#00F_FFFF#;
      M.Pad := Key (F + 16 .. F + 31);
   end Start;

   --  One block of 16 bytes into the sum; High is 2**128 for a full block,
   --  0 for the last when it was padded with its 1 already.
   procedure Block (H : in out Limbs; R : Limbs; Data : Byte_Array; High : Unsigned_32)
   with Pre => Data'Length = 16 and then High <= 2**24
   is
      F  : constant Natural := Data'First;
      S1 : constant Unsigned_64 := Unsigned_64 (R (1)) * 5;
      S2 : constant Unsigned_64 := Unsigned_64 (R (2)) * 5;
      S3 : constant Unsigned_64 := Unsigned_64 (R (3)) * 5;
      S4 : constant Unsigned_64 := Unsigned_64 (R (4)) * 5;
      H0, H1, H2, H3, H4 : Unsigned_64;
      D0, D1, D2, D3, D4, C : Unsigned_64;
   begin
      H0 := Unsigned_64 (H (0) + (Little_32 (Data, F) and Mask_26));
      H1 := Unsigned_64 (H (1) + (Shift_Right (Little_32 (Data, F + 3), 2) and Mask_26));
      H2 := Unsigned_64 (H (2) + (Shift_Right (Little_32 (Data, F + 6), 4) and Mask_26));
      H3 := Unsigned_64 (H (3) + (Shift_Right (Little_32 (Data, F + 9), 6) and Mask_26));
      H4 := Unsigned_64 (H (4) + (Shift_Right (Little_32 (Data, F + 12), 8) or High));

      D0 := H0 * Unsigned_64 (R (0)) + H1 * S4 + H2 * S3 + H3 * S2 + H4 * S1;
      D1 := H0 * Unsigned_64 (R (1)) + H1 * Unsigned_64 (R (0)) + H2 * S4 + H3 * S3 + H4 * S2;
      D2 := H0 * Unsigned_64 (R (2)) + H1 * Unsigned_64 (R (1)) + H2 * Unsigned_64 (R (0)) + H3 * S4 + H4 * S3;
      D3 := H0 * Unsigned_64 (R (3)) + H1 * Unsigned_64 (R (2)) + H2 * Unsigned_64 (R (1))
        + H3 * Unsigned_64 (R (0)) + H4 * S4;
      D4 := H0 * Unsigned_64 (R (4)) + H1 * Unsigned_64 (R (3)) + H2 * Unsigned_64 (R (2))
        + H3 * Unsigned_64 (R (1)) + H4 * Unsigned_64 (R (0));

      C := Shift_Right (D0, 26);  H (0) := Unsigned_32 (D0 and Mask_26);
      D1 := D1 + C;  C := Shift_Right (D1, 26);  H (1) := Unsigned_32 (D1 and Mask_26);
      D2 := D2 + C;  C := Shift_Right (D2, 26);  H (2) := Unsigned_32 (D2 and Mask_26);
      D3 := D3 + C;  C := Shift_Right (D3, 26);  H (3) := Unsigned_32 (D3 and Mask_26);
      D4 := D4 + C;  C := Shift_Right (D4, 26);  H (4) := Unsigned_32 (D4 and Mask_26);
      H (0) := H (0) + Unsigned_32 (C and 16#FFFF_FFFF#) * 5;   --  C is below 2**31: the mask is for the prover
      H (1) := H (1) + Shift_Right (H (0), 26);
      H (0) := H (0) and Mask_26;
   end Block;

   procedure Add (M : in out Context; Data : Byte_Array) is
      N : Natural := M.Filled;
   begin
      for B of Data loop
         pragma Loop_Invariant (N < 16);
         M.Buffer (N) := B;
         N := N + 1;
         if N = 16 then
            Block (M.H, M.R, M.Buffer, 2**24);
            N := 0;
         end if;
      end loop;
      M.Filled := N;
   end Add;

   procedure Finish (M : in out Context; Tag : out Byte_Array) is
      H     : Limbs renames M.H;
      G     : Limbs := [others => 0];
      C     : Unsigned_32;
      Mask  : Unsigned_32;
      F     : Unsigned_64;
      Words : array (0 .. 3) of Unsigned_32 := [others => 0];
   begin
      Tag := [others => 0];
      if M.Filled > 0 then
         M.Buffer (M.Filled) := 1;
         M.Buffer (M.Filled + 1 .. 15) := [others => 0];
         Block (M.H, M.R, M.Buffer, 0);
      end if;
      --  Carry fully, then h - p, kept if it did not go below zero.
      C := Shift_Right (H (1), 26);  H (1) := H (1) and Mask_26;
      H (2) := H (2) + C;  C := Shift_Right (H (2), 26);  H (2) := H (2) and Mask_26;
      H (3) := H (3) + C;  C := Shift_Right (H (3), 26);  H (3) := H (3) and Mask_26;
      H (4) := H (4) + C;  C := Shift_Right (H (4), 26);  H (4) := H (4) and Mask_26;
      H (0) := H (0) + C * 5;  C := Shift_Right (H (0), 26);  H (0) := H (0) and Mask_26;
      H (1) := H (1) + C;

      G (0) := H (0) + 5;  C := Shift_Right (G (0), 26);  G (0) := G (0) and Mask_26;
      G (1) := H (1) + C;  C := Shift_Right (G (1), 26);  G (1) := G (1) and Mask_26;
      G (2) := H (2) + C;  C := Shift_Right (G (2), 26);  G (2) := G (2) and Mask_26;
      G (3) := H (3) + C;  C := Shift_Right (G (3), 26);  G (3) := G (3) and Mask_26;
      G (4) := H (4) + C - 2**26;

      --  All ones when g did not borrow (g = h - p is the answer), else 0.
      Mask := Shift_Right (G (4), 31) - 1;
      for I in 0 .. 4 loop
         H (I) := (H (I) and not Mask) or (G (I) and Mask);
      end loop;

      Words (0) := H (0) or Shift_Left (H (1), 26);
      Words (1) := Shift_Right (H (1), 6) or Shift_Left (H (2), 20);
      Words (2) := Shift_Right (H (2), 12) or Shift_Left (H (3), 14);
      Words (3) := Shift_Right (H (3), 18) or Shift_Left (H (4), 8);

      F := 0;
      for I in 0 .. 3 loop
         F := Unsigned_64 (Words (I)) + Unsigned_64 (Little_32 (M.Pad, 4 * I)) + Shift_Right (F, 32);
         for J in 0 .. 3 loop
            Tag (Tag'First + 4 * I + J) := Byte (Shift_Right (F, 8 * J) and 16#FF#);
         end loop;
      end loop;
      Clear (G);
      Clear (M.R);
      Clear (M.H);
      Wipe (M.Pad);
      Wipe (M.Buffer);
      M.Filled := 0;
   end Finish;

   function MAC (Key, Data : Byte_Array) return Byte_Array is
      M      : Context;
      Result : Byte_Array (0 .. Tag_Size - 1);
   begin
      Start (M, Key);
      Add (M, Data);
      Finish (M, Result);
      return Result;
   end MAC;

end Sigillum.Poly1305;
