with Interfaces; use Interfaces;
with Sigillum.Big; use Sigillum.Big;
with Sigillum.SHA2; use Sigillum.SHA2;

package body Sigillum.ECDSA with SPARK_Mode is

   function From_Hex (Text : String) return Number
   with Pre => Text'Length mod 2 = 0 and then Text'Length <= 2 * Max_Bytes
   is
      function Digit (C : Character) return Byte is
        (case C is
            when '0' .. '9' => Character'Pos (C) - Character'Pos ('0'),
            when 'a' .. 'f' => Character'Pos (C) - Character'Pos ('a') + 10,
            when others => 0);
      Data : Byte_Array (0 .. Text'Length / 2 - 1);
   begin
      for I in Data'Range loop
         Data (I) := Digit (Text (Text'First + 2 * I)) * 16 + Digit (Text (Text'First + 2 * I + 1));
      end loop;
      return From_Bytes (Data);
   end From_Hex;

   function "+" (Text : String) return Number renames From_Hex;

   type Parameters is record
      Prime, B, G_X, G_Y, Order : Number;
      Size                       : Positive;   --  bytes of a coordinate
   end record;

   --  From OpenSSL's explicit parameters (FIPS 186-5, SP 800-186, 3.2.1);
   --  the curve's a is p - 3, which the doubling formula below assumes.
   Curves : constant array (Curve) of Parameters :=
     [P_256 =>
        (Prime => +("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
         B     => +("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
         G_X   => +("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
         G_Y   => +("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
         Order => +("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
         Size  => 32),
      P_384 =>
        (Prime => +("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe" &
                    "ffffffff0000000000000000ffffffff"),
         B     => +("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875a" &
                    "c656398d8a2ed19d2a85c8edd3ec2aef"),
         G_X   => +("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a38" &
                    "5502f25dbf55296c3a545e3872760ab7"),
         G_Y   => +("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c0" &
                    "0a60b1ce1d7e819d7a431d7c90ea0e5f"),
         Order => +("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf" &
                    "581a0db248b0a77aecec196accc52973"),
         Size  => 48)];

   --  A point in Jacobian coordinates (x = X / Z**2, y = Y / Z**3), each in
   --  Montgomery form; Z = 0 is the point at infinity.
   type Point is record
      X, Y, Z : Number := Zero;
   end record;

   Infinity : constant Point := (X => Zero, Y => Zero, Z => Zero);

   function Is_Infinity (P : Point) return Boolean is (Is_Zero (P.Z));

   --  2 P (dbl-2001-b, for a = -3).
   function Double (F : Modulus; P : Point) return Point is
   begin
      if Is_Infinity (P) or else Is_Zero (P.Y) then
         return Infinity;
      end if;
      declare
         Delta_Z : constant Number := Form_Multiply (F, P.Z, P.Z);
         Gamma   : constant Number := Form_Multiply (F, P.Y, P.Y);
         Beta    : constant Number := Form_Multiply (F, P.X, Gamma);
         T       : constant Number := Form_Multiply (F, Subtract (F, P.X, Delta_Z), Add (F, P.X, Delta_Z));
         Alpha   : constant Number := Add (F, Add (F, T, T), T);
         Beta_4  : constant Number := Add (F, Add (F, Beta, Beta), Add (F, Beta, Beta));
         Beta_8  : constant Number := Add (F, Beta_4, Beta_4);
         X3      : constant Number := Subtract (F, Form_Multiply (F, Alpha, Alpha), Beta_8);
         YZ      : constant Number := Add (F, P.Y, P.Z);
         Z3      : constant Number := Subtract (F, Subtract (F, Form_Multiply (F, YZ, YZ), Gamma), Delta_Z);
         G2      : constant Number := Form_Multiply (F, Gamma, Gamma);
         G2_8    : constant Number := Add (F, Add (F, Add (F, G2, G2), Add (F, G2, G2)),
                                           Add (F, Add (F, G2, G2), Add (F, G2, G2)));
         Y3      : constant Number := Subtract (F, Form_Multiply (F, Alpha, Subtract (F, Beta_4, X3)), G2_8);
      begin
         return (X3, Y3, Z3);
      end;
   end Double;

   --  P + Q (add-2007-bl), falling back to doubling when P = Q.
   function Add (F : Modulus; P, Q : Point) return Point is
   begin
      if Is_Infinity (P) then
         return Q;
      elsif Is_Infinity (Q) then
         return P;
      end if;
      declare
         Z1Z1 : constant Number := Form_Multiply (F, P.Z, P.Z);
         Z2Z2 : constant Number := Form_Multiply (F, Q.Z, Q.Z);
         U1   : constant Number := Form_Multiply (F, P.X, Z2Z2);
         U2   : constant Number := Form_Multiply (F, Q.X, Z1Z1);
         S1   : constant Number := Form_Multiply (F, Form_Multiply (F, P.Y, Q.Z), Z2Z2);
         S2   : constant Number := Form_Multiply (F, Form_Multiply (F, Q.Y, P.Z), Z1Z1);
         H    : constant Number := Subtract (F, U2, U1);
         R    : constant Number := Add (F, Subtract (F, S2, S1), Subtract (F, S2, S1));
      begin
         if Is_Zero (H) then
            if Is_Zero (R) then
               return Double (F, P);
            end if;
            return Infinity;
         end if;
         declare
            H2   : constant Number := Add (F, H, H);
            I    : constant Number := Form_Multiply (F, H2, H2);
            J    : constant Number := Form_Multiply (F, H, I);
            V    : constant Number := Form_Multiply (F, U1, I);
            X3   : constant Number := Subtract (F, Subtract (F, Form_Multiply (F, R, R), J), Add (F, V, V));
            SJ   : constant Number := Form_Multiply (F, S1, J);
            Y3   : constant Number := Subtract (F, Form_Multiply (F, R, Subtract (F, V, X3)), Add (F, SJ, SJ));
            ZZ   : constant Number := Add (F, P.Z, Q.Z);
            Z3   : constant Number :=
              Form_Multiply (F, Subtract (F, Subtract (F, Form_Multiply (F, ZZ, ZZ), Z1Z1), Z2Z2), H);
         begin
            return (X3, Y3, Z3);
         end;
      end;
   end Add;

   --  Bit I (0 the least) of N.
   function Bit (N : Number; I : Natural) return Boolean is
     (I < 32 * Max_Limbs and then (Interfaces.Shift_Right (N (I / 32), I mod 32) and 1) = 1);

   --  A DER INTEGER at Data (At_Byte ..), positive and minimal, of at most
   --  Size bytes once its sign byte is dropped.
   procedure Integer_At (Data : Byte_Array; At_Byte : in out Natural; Size : Positive;
                         Value : out Number; Ok : out Boolean) is
      Length : Natural;
   begin
      Value := Zero;
      Ok := False;
      if At_Byte > Data'Last or else Data'Last - At_Byte < 2 or else Data (At_Byte) /= 16#02# then
         return;
      end if;
      Length := Natural (Data (At_Byte + 1));
      if Length = 0 or else Length > 127 or else Data'Last - At_Byte - 1 < Length then
         return;
      end if;
      declare
         First : constant Natural := At_Byte + 2;
         Last  : constant Natural := First + Length - 1;
      begin
         if Data (First) >= 16#80# then
            return;   --  negative
         elsif Length > 1 and then Data (First) = 0 and then Data (First + 1) < 16#80# then
            return;   --  not minimal
         end if;
         declare
            Start : constant Natural := (if Data (First) = 0 and then Length > 1 then First + 1 else First);
         begin
            if Last - Start + 1 > Size then
               return;
            end if;
            Value := From_Bytes (Data (Start .. Last));
         end;
         At_Byte := Last + 1;
         Ok := True;
      end;
   end Integer_At;

   function Verify
     (On : Curve; Public_Key : Byte_Array; Hash : SHA2.Algorithm; Message, Signature : Byte_Array) return Boolean
   is
      C       : constant Parameters := Curves (On);
      F, N    : Modulus;
      Ok      : Boolean;
      R, S    : Number := [others => 0];   --  for the prover: set by Read_Signature when Ok
      At_Byte : Natural := 0;

      --  The signature, a SEQUENCE (short length: at most 2 * 51 bytes) of r
      --  and s, each from 1 to n - 1.
      procedure Read_Signature is
      begin
         Ok := Signature'Length in 8 .. 127 and then Signature (Signature'First) = 16#30#
           and then Natural (Signature (Signature'First + 1)) = Signature'Length - 2;
         if not Ok then
            return;
         end if;
         At_Byte := Signature'First + 2;   --  after the SEQUENCE's tag and length
         Integer_At (Signature, At_Byte, C.Size, R, Ok);
         if not Ok then
            return;
         end if;
         Integer_At (Signature, At_Byte, C.Size, S, Ok);
         Ok := Ok and then At_Byte = Signature'Last + 1
           and then not Is_Zero (R) and then not Is_Zero (S) and then R < C.Order and then S < C.Order;
      end Read_Signature;

   begin
      Read_Signature;
      if not Ok then
         return False;
      end if;

      --  The key: 4, x, y, each below p, and on the curve y**2 = x**3 - 3 x + b.
      if Public_Key'Length /= 1 + 2 * C.Size or else Public_Key (Public_Key'First) /= 4 then
         return False;
      end if;
      Prepare (F, C.Prime, Ok);
      if not Ok then
         return False;
      end if;
      Prepare (N, C.Order, Ok);
      if not Ok then
         return False;
      end if;
      declare
         QX : constant Number := From_Bytes (Public_Key (Public_Key'First + 1 .. Public_Key'First + C.Size));
         QY : constant Number := From_Bytes (Public_Key (Public_Key'First + 1 + C.Size .. Public_Key'Last));
      begin
         if not (QX < C.Prime) or else not (QY < C.Prime) then
            return False;
         end if;
         declare
            Three : constant Number := [0 => 3, others => 0];
            Right : constant Number :=
              Add (F, Subtract (F, Multiply (F, Multiply (F, QX, QX), QX), Multiply (F, Three, QX)), C.B);
         begin
            if Multiply (F, QY, QY) /= Right then
               return False;
            end if;
         end;

         declare
            --  e: the hash's leftmost bits, as many as the order has, mod n.
            Digest : constant Byte_Array := SHA2.Hash (Hash, Message);
            Used   : constant Natural := Natural'Min (Digest'Length, C.Size);
            E      : constant Number := Reduce_Once (N, From_Bytes (Digest (0 .. Used - 1)));
            W      : constant Number := Inverse (N, S);
            U1     : constant Number := Multiply (N, E, W);
            U2     : constant Number := Multiply (N, R, W);
            One_F  : constant Number := To_Form (F, One);
            G      : constant Point := (To_Form (F, C.G_X), To_Form (F, C.G_Y), One_F);
            Q      : constant Point := (To_Form (F, QX), To_Form (F, QY), One_F);
            GQ     : constant Point := Add (F, G, Q);
            Sum    : Point;
         begin
            --  u1 G + u2 Q at once (Shamir's trick); all of it is public.
            for I in reverse 0 .. 8 * C.Size - 1 loop
               Sum := Double (F, Sum);
               if Bit (U1, I) and then Bit (U2, I) then
                  Sum := Add (F, Sum, GQ);
               elsif Bit (U1, I) then
                  Sum := Add (F, Sum, G);
               elsif Bit (U2, I) then
                  Sum := Add (F, Sum, Q);
               end if;
            end loop;
            if Is_Infinity (Sum) then
               return False;
            end if;
            declare
               Z_Inverse : constant Number := Inverse (F, From_Form (F, Sum.Z));
               X_Affine  : constant Number :=
                 Multiply (F, From_Form (F, Sum.X), Multiply (F, Z_Inverse, Z_Inverse));
            begin
               --  x mod n: x < p < 2 n for both curves.
               return Reduce_Once (N, X_Affine) = R;
            end;
         end;
      end;
   end Verify;

end Sigillum.ECDSA;
