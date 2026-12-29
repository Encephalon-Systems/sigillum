--  A strict reader of DER (X.690), the encoding of certificates. Strict
--  means one encoding for each value: definite lengths in their shortest
--  form, one-byte tags, and nothing after the last element; anything else
--  is refused, never guessed at.
--
--  Nothing is copied: an element is where it lies in the caller's bytes.
package Sigillum.DER with SPARK_Mode is

   --  Tags met in certificates.
   Boolean_Tag      : constant Byte := 16#01#;
   Integer_Tag      : constant Byte := 16#02#;
   Bit_String_Tag   : constant Byte := 16#03#;
   Octet_String_Tag : constant Byte := 16#04#;
   Null_Tag         : constant Byte := 16#05#;
   OID_Tag          : constant Byte := 16#06#;
   UTC_Time_Tag     : constant Byte := 16#17#;
   General_Time_Tag : constant Byte := 16#18#;
   Sequence_Tag     : constant Byte := 16#30#;
   Set_Tag          : constant Byte := 16#31#;

   --  [N] with a constructed (explicit) or a primitive (implicit) value.
   function Context (N : Natural) return Byte is (16#A0# + Byte (N)) with Pre => N <= 30;
   function Context_Primitive (N : Natural) return Byte is (16#80# + Byte (N)) with Pre => N <= 30;

   --  An element: its tag, where its contents are, and where the next
   --  element starts. An empty content has Last = First - 1.
   type Element is record
      Tag         : Byte := 0;
      First       : Byte_Index := 0;
      Last        : Integer range -1 .. Max_Index := 0;   --  First - 1 when empty
      Next        : Natural := 0;
   end record;

   --  The element at Data (At_Byte ..) that ends at or before Data (Limit).
   procedure Read (Data : Byte_Array; At_Byte, Limit : Natural; E : out Element; Ok : out Boolean)
   with Pre  => Data'Last < Integer'Last,
        Post => (if Ok then E.First >= Data'First and then E.Last <= Limit and then E.Last <= Data'Last
                            and then E.Next = E.Last + 1 and then E.First > At_Byte and then E.Last >= E.First - 1);

   --  Read, and Ok only if the tag is Tag.
   procedure Expect (Data : Byte_Array; At_Byte, Limit : Natural; Tag : Byte; E : out Element; Ok : out Boolean)
   with Pre  => Data'Last < Integer'Last,
        Post => (if Ok then E.Tag = Tag and then E.First >= Data'First and then E.Last <= Limit
                            and then E.Last <= Data'Last and then E.Next = E.Last + 1 and then E.First > At_Byte
                            and then E.Last >= E.First - 1);

   function Length (E : Element) return Natural is (if E.Last >= E.First then E.Last - E.First + 1 else 0);

   --  Whether E's contents are exactly Value (for an OID, say).
   function Holds (Data : Byte_Array; E : Element; Value : Byte_Array) return Boolean;

end Sigillum.DER;
