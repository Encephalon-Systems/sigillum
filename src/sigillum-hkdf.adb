with Sigillum.HMAC;

package body Sigillum.HKDF with SPARK_Mode is

   function Extract (Kind : Algorithm; Salt, Secret : Byte_Array) return Byte_Array is
     (HMAC.MAC (Kind, Salt, Secret));

   procedure Expand (Kind : Algorithm; Key, Info : Byte_Array; Output : out Byte_Array) is
      Size : constant Digest_Size := Digest_Length (Kind);
      T    : Byte_Array (0 .. Size - 1) := [others => 0];   --  the block before
      Done : Natural := 0;
      M    : HMAC.Context;
   begin
      Output := [others => 0];
      for Round in 1 .. 255 loop
         exit when Done >= Output'Length;
         pragma Loop_Invariant (Done = (Round - 1) * Size and then Done < Output'Length);
         HMAC.Start (M, Kind, Key);
         if Round > 1 then
            HMAC.Add (M, T);
         end if;
         HMAC.Add (M, Info);
         HMAC.Add (M, [0 => Byte (Round)]);
         HMAC.Finish (M, T);
         declare
            N : constant Positive := Natural'Min (Size, Output'Length - Done);
         begin
            Output (Output'First + Done .. Output'First + Done + N - 1) := T (0 .. N - 1);
            Done := Done + N;
         end;
      end loop;
      Wipe (T);
   end Expand;

end Sigillum.HKDF;
