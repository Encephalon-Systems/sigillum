package body Sigillum with SPARK_Mode is

   function Same (A, B : Byte_Array) return Boolean is
      Differ : Byte := 0;
   begin
      if A'Length /= B'Length then
         return False;   --  lengths are not secret
      end if;
      for I in 0 .. A'Length - 1 loop
         Differ := Differ or (A (A'First + I) xor B (B'First + I));
         pragma Loop_Invariant
           ((Differ = 0) = (for all J in 0 .. I => A (A'First + J) = B (B'First + J)));
      end loop;
      return Differ = 0;
   end Same;

   procedure Wipe (Secret : out Byte_Array) is
   begin
      Secret := [others => 0];
   end Wipe;

end Sigillum;
