with Ada.Strings.Fixed;

package body Sigillum.PEM with SPARK_Mode is

   Begin_Line : constant String := "-----BEGIN CERTIFICATE-----";
   End_Line   : constant String := "-----END CERTIFICATE-----";

   function Value (C : Character) return Integer is
     (case C is
         when 'A' .. 'Z' => Character'Pos (C) - Character'Pos ('A'),
         when 'a' .. 'z' => Character'Pos (C) - Character'Pos ('a') + 26,
         when '0' .. '9' => Character'Pos (C) - Character'Pos ('0') + 52,
         when '+' => 62,
         when '/' => 63,
         when others => -1);

   --  Base64 in Text, white space ignored, into Output (1 .. Length).
   procedure Decode (Text : String; Output : out Byte_Array; Length : out Natural; Ok : out Boolean)
   with Pre => Output'First = 1
   is
      Bits  : Natural := 0;   --  bits waiting
      Count : Natural := 0;   --  how many
      Pads  : Natural := 0;
   begin
      Output := [others => 0];
      Length := 0;
      Ok := True;
      for C of Text loop
         pragma Loop_Invariant (Count < 8 and then Bits < 2**Count and then Pads <= 2
                                and then Length <= Output'Length);
         if C in ' ' | ASCII.HT | ASCII.CR | ASCII.LF then
            null;
         elsif C = '=' then
            if Pads = 2 then
               Ok := False;   --  more padding than Base64 has
               return;
            end if;
            Pads := Pads + 1;
         elsif Value (C) < 0 or else Pads > 0 then
            Ok := False;   --  a stray character, or data after the padding
            return;
         else
            Bits := Bits * 64 + Value (C);
            Count := Count + 6;
            if Count >= 8 then
               if Length >= Output'Length then
                  Ok := False;
                  return;
               end if;
               Length := Length + 1;
               Count := Count - 8;
               Output (Length) := Byte ((Bits / 2**Count) mod 256);   --  below 256 already: for the prover
               Bits := Bits mod 2**Count;
            end if;
         end if;
      end loop;
      Ok := Pads <= 2 and then Bits = 0;
   end Decode;

   procedure Next_Certificate
     (Text : String; From : in out Positive; Output : out Byte_Array; Length : out Natural; Found : out Boolean)
   is
      Start, Stop : Natural;
      Ok          : Boolean;
   begin
      Output := [others => 0];
      Length := 0;
      Found := False;
      loop
         pragma Loop_Invariant (From >= Text'First);
         exit when From > Text'Last;
         Start := Ada.Strings.Fixed.Index (Text (From .. Text'Last), Begin_Line);
         exit when Start = 0;
         Stop := Ada.Strings.Fixed.Index (Text (Start .. Text'Last), End_Line);
         exit when Stop = 0;
         From := Stop + End_Line'Length;
         Decode (Text (Start + Begin_Line'Length .. Stop - 1), Output, Length, Ok);
         if Ok and then Length > 0 then
            Found := True;
            return;
         end if;
      end loop;
      if From <= Text'Last then
         From := Text'Last + 1;
      end if;
   end Next_Certificate;

end Sigillum.PEM;
