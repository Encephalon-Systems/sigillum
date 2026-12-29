package body Sigillum.DER with SPARK_Mode is

   procedure Read (Data : Byte_Array; At_Byte, Limit : Natural; E : out Element; Ok : out Boolean) is
      Last_Usable : constant Integer := Integer'Min (Limit, Data'Last);
      Pos         : Natural := At_Byte;
      Length      : Natural := 0;
   begin
      E := (others => <>);
      Ok := False;
      if At_Byte < Data'First or else Pos >= Last_Usable then
         return;   --  not even a tag and a length
      end if;
      E.Tag := Data (Pos);
      if (E.Tag and 16#1F#) = 16#1F# then
         return;   --  a tag of several bytes: none in certificates
      end if;
      Pos := Pos + 1;
      if Data (Pos) < 16#80# then
         Length := Natural (Data (Pos));
         Pos := Pos + 1;
      else
         declare
            Count : constant Natural := Natural (Data (Pos) and 16#7F#);
         begin
            --  1 to 3 length bytes (16 MB is far beyond any certificate),
            --  no leading zero, and only when the short form cannot say it.
            if Count = 0 or else Count > 3 or else Pos > Last_Usable - Count or else Data (Pos + 1) = 0 then
               return;
            end if;
            for I in 1 .. Count loop
               pragma Loop_Invariant (Length < 2**(8 * (I - 1)));
               Length := Length * 256 + Natural (Data (Pos + I));
            end loop;
            if Length < 128 then
               return;
            end if;
            Pos := Pos + Count + 1;
         end;
      end if;
      if Pos > Last_Usable + 1 or else Length > Last_Usable + 1 - Pos or else Pos > Max_Index then
         return;   --  runs past the end (or, empty, starts past the last index there can be)
      end if;
      E.First := Pos;
      E.Last := Pos + Length - 1;
      E.Next := Pos + Length;
      Ok := True;
   end Read;

   procedure Expect (Data : Byte_Array; At_Byte, Limit : Natural; Tag : Byte; E : out Element; Ok : out Boolean) is
   begin
      Read (Data, At_Byte, Limit, E, Ok);
      Ok := Ok and then E.Tag = Tag;
   end Expect;

   function Holds (Data : Byte_Array; E : Element; Value : Byte_Array) return Boolean is
     (Length (E) = Value'Length and then E.First >= Data'First and then E.Last <= Data'Last
      and then (for all I in 0 .. Value'Length - 1 => Data (E.First + I) = Value (Value'First + I)));

end Sigillum.DER;
