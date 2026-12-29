with Interfaces; use Interfaces;

package body Sigillum.AES with SPARK_Mode is

   --  All ones if the top bit of X is set, else 0: a mask, not a branch.
   function Top_Mask (X : Byte) return Byte is (Byte (0) - Byte (Shift_Right (Unsigned_8 (X), 7)));
   function Low_Mask (X : Byte) return Byte is (Byte (0) - (X and 1));

   --  X times 2 in GF(2**8), modulo x**8 + x**4 + x**3 + x + 1.
   function Times_2 (X : Byte) return Byte is
     (Byte (Shift_Left (Unsigned_8 (X), 1)) xor (16#1B# and Top_Mask (X)));

   function Times (A, B : Byte) return Byte is
      R : Byte := 0;
      X : Byte := A;
      Y : Byte := B;
   begin
      for I in 1 .. 8 loop
         R := R xor (X and Low_Mask (Y));
         X := Times_2 (X);
         Y := Byte (Shift_Right (Unsigned_8 (Y), 1));
      end loop;
      return R;
   end Times;

   --  X**254, which is 1 / X (and 0 for 0): x**2 * x**4 * ... * x**128.
   function Inverse (X : Byte) return Byte is
      Power  : Byte := X;
      Result : Byte := 1;
   begin
      for I in 1 .. 7 loop
         Power := Times (Power, Power);
         Result := Times (Result, Power);
      end loop;
      return Result;
   end Inverse;

   function Rotl (X : Byte; N : Natural) return Byte is (Byte (Rotate_Left (Unsigned_8 (X), N)));

   function S_Box (X : Byte) return Byte is
      B : constant Byte := Inverse (X);
   begin
      return B xor Rotl (B, 1) xor Rotl (B, 2) xor Rotl (B, 3) xor Rotl (B, 4) xor 16#63#;
   end S_Box;

   procedure Expand (Key : Byte_Array; Schedule : out Key_Schedule) is
      Nk    : constant Positive := Key'Length / 4;
      Words : constant Positive := 4 * ((if Nk = 4 then 10 else 14) + 1);
      W     : Byte_Array (0 .. 4 * 60 - 1) := [others => 0];
      T     : Byte_Array (0 .. 3);
      Rcon  : Byte := 1;
   begin
      Schedule := (Rounds => (if Nk = 4 then 10 else 14), others => <>);
      W (0 .. Key'Length - 1) := Key;
      for I in Nk .. Words - 1 loop
         T := W (4 * (I - 1) .. 4 * I - 1);
         if I mod Nk = 0 then
            T := [S_Box (T (1)) xor Rcon, S_Box (T (2)), S_Box (T (3)), S_Box (T (0))];
            Rcon := Times_2 (Rcon);
         elsif Nk = 8 and then I mod Nk = 4 then
            T := [S_Box (T (0)), S_Box (T (1)), S_Box (T (2)), S_Box (T (3))];
         end if;
         for J in 0 .. 3 loop
            W (4 * I + J) := W (4 * (I - Nk) + J) xor T (J);
         end loop;
      end loop;
      for R in 0 .. Schedule.Rounds loop
         Schedule.Keys (R) := W (16 * R .. 16 * R + 15);
      end loop;
      Sigillum.Wipe (W);
      Sigillum.Wipe (T);
   end Expand;

   procedure Encrypt (Schedule : Key_Schedule; Input : Byte_Array; Output : out Byte_Array) is
      S, T : Byte_Array (0 .. 15) := [others => 0];
   begin
      for I in 0 .. 15 loop
         S (I) := Input (Input'First + I) xor Schedule.Keys (0) (I);
      end loop;
      for Round in 1 .. Schedule.Rounds loop
         --  SubBytes and ShiftRows: byte (row R, column C) comes from column C + R.
         for C in 0 .. 3 loop
            for R in 0 .. 3 loop
               T (R + 4 * C) := S_Box (S (R + 4 * ((C + R) mod 4)));
            end loop;
         end loop;
         if Round < Schedule.Rounds then
            --  MixColumns, in every round but the last: each column, read as a
            --  polynomial over GF(2**8), times a fixed one (FIPS 197, 5.1.3).
            for C in 0 .. 3 loop
               declare
                  A0 : constant Byte := T (4 * C);
                  A1 : constant Byte := T (4 * C + 1);
                  A2 : constant Byte := T (4 * C + 2);
                  A3 : constant Byte := T (4 * C + 3);
               begin
                  T (4 * C)     := Times_2 (A0) xor (Times_2 (A1) xor A1) xor A2 xor A3;
                  T (4 * C + 1) := A0 xor Times_2 (A1) xor (Times_2 (A2) xor A2) xor A3;
                  T (4 * C + 2) := A0 xor A1 xor Times_2 (A2) xor (Times_2 (A3) xor A3);
                  T (4 * C + 3) := (Times_2 (A0) xor A0) xor A1 xor A2 xor Times_2 (A3);
               end;
            end loop;
         end if;
         for I in 0 .. 15 loop
            S (I) := T (I) xor Schedule.Keys (Round) (I);
         end loop;
      end loop;
      Output := S;
      Sigillum.Wipe (S);
      Sigillum.Wipe (T);
   end Encrypt;

   procedure Wipe (Schedule : in out Key_Schedule) is
   begin
      for K of Schedule.Keys loop
         Sigillum.Wipe (K);
      end loop;
   end Wipe;

end Sigillum.AES;
