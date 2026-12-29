--  Fetches a page over TLS 1.3 with Sigillum, to try it against a server:
--
--     tls_get HOST [PORT [PATH [ROOTS.pem]]]
--
--  The roots default to the system's. Prints the handshake's outcome and
--  the start of the answer. Sockets, randomness and the clock are here,
--  not in Sigillum.
with Ada.Calendar;            use Ada.Calendar;
with Ada.Calendar.Formatting;
with Ada.Command_Line;        use Ada.Command_Line;
with Ada.Streams;             use Ada.Streams;
with Ada.Streams.Stream_IO;
with Ada.Strings.Unbounded;   use Ada.Strings.Unbounded;
with Ada.Text_IO;             use Ada.Text_IO;
with GNAT.Sockets;            use GNAT.Sockets;
with Sigillum;                use Sigillum;
with Sigillum.PEM;
with Sigillum.TLS;            use Sigillum.TLS;
with Sigillum.X509;

procedure TLS_Get is
   Host  : constant String := (if Argument_Count >= 1 then Argument (1) else "example.org");
   Port  : constant Port_Type := (if Argument_Count >= 2 then Port_Type'Value (Argument (2)) else 443);
   Path  : constant String := (if Argument_Count >= 3 then Argument (3) else "/");
   Roots : constant String :=
     (if Argument_Count >= 4 then Argument (4) else "/etc/ssl/certs/ca-certificates.crt");

   type Trust_Access is access Trust_Store;
   type Session_Access is access Session;
   Trust : constant Trust_Access := new Trust_Store;
   S     : constant Session_Access := new Session;

   function Random (N : Positive) return Byte_Array is
      F      : Ada.Streams.Stream_IO.File_Type;
      Result : Byte_Array (0 .. N - 1);
   begin
      Ada.Streams.Stream_IO.Open (F, Ada.Streams.Stream_IO.In_File, "/dev/urandom");
      Byte_Array'Read (Ada.Streams.Stream_IO.Stream (F), Result);
      Ada.Streams.Stream_IO.Close (F);
      return Result;
   end Random;

   function Now return X509.Time is
      T : constant String := Ada.Calendar.Formatting.Image (Clock);   --  "YYYY-MM-DD HH:MM:SS", UTC
   begin
      return X509.Time'Value (T (1 .. 4) & T (6 .. 7) & T (9 .. 10) & T (12 .. 13) & T (15 .. 16) & T (18 .. 19));
   end Now;

   procedure Load_Roots is
      F    : File_Type;
      Text : Unbounded_String;
      From : Positive := 1;
      Data : Byte_Array (1 .. 16_384);
      Size : Natural;
      Found, Ok : Boolean;
   begin
      Open (F, In_File, Roots);
      while not End_Of_File (F) loop
         Append (Text, Get_Line (F) & ASCII.LF);
      end loop;
      Close (F);
      loop
         PEM.Next_Certificate (To_String (Text), From, Data, Size, Found);
         exit when not Found;
         Add_Root (Trust.all, Data (1 .. Size), Ok);
      end loop;
   end Load_Roots;

   Socket  : Socket_Type;
   Address : Sock_Addr_Type;
   Buffer  : Byte_Array (0 .. 65_535);
   Size    : Natural;

   procedure Flush is
   begin
      while Pending (S.all) > 0 loop
         Take (S.all, Buffer, Size);
         declare
            Raw  : Stream_Element_Array (1 .. Stream_Element_Offset (Size));
            Last : Stream_Element_Offset;
         begin
            for I in Raw'Range loop
               Raw (I) := Stream_Element (Buffer (Natural (I) - 1));
            end loop;
            Send_Socket (Socket, Raw, Last);
         end;
      end loop;
   end Flush;

   Shown    : Natural := 0;
   Answered : Boolean := False;
begin
   Load_Roots;
   Put_Line ("roots:" & Trust.Count'Image);
   Address := (Family_Inet, Addresses (Get_Host_By_Name (Host), 1), Port);
   Create_Socket (Socket);
   Connect_Socket (Socket, Address);
   Begin_Handshake (S.all, Host, Random (32), Random (32), Random (32), Now);
   Flush;
   loop
      declare
         Raw  : Stream_Element_Array (1 .. 16_384);
         Last : Stream_Element_Offset;
         Used : Natural;
      begin
         Receive_Socket (Socket, Raw, Last);
         exit when Last < Raw'First;
         declare
            Data : Byte_Array (0 .. Natural (Last) - 1);
            From : Natural := 0;
         begin
            for I in Data'Range loop
               Data (I) := Byte (Raw (Stream_Element_Offset (I) + 1));
            end loop;
            while From < Data'Length loop
               Receive (S.all, Trust.all, Data (From .. Data'Last), Used);
               From := From + Used;
               if State (S.all) = Open and then not Answered then
                  Answered := True;
                  Put_Line ("handshake done, suite" & Suite (S.all)'Image);
                  declare
                     Ask : constant String := "GET " & Path & " HTTP/1.1" & ASCII.CR & ASCII.LF & "Host: " & Host
                       & ASCII.CR & ASCII.LF & "Connection: close" & ASCII.CR & ASCII.LF & ASCII.CR & ASCII.LF;
                     Ok  : Boolean;
                  begin
                     Send (S.all, [for I in 0 .. Ask'Length - 1 => Character'Pos (Ask (Ask'First + I))], Ok);
                  end;
               end if;
               while Readable (S.all) > 0 loop
                  Read (S.all, Buffer, Size);
                  for I in 0 .. Size - 1 loop
                     if Shown < 400 then
                        Put (Character'Val (Buffer (I)));
                     end if;
                     Shown := Shown + 1;
                  end loop;
               end loop;
               exit when Used = 0 and then Readable (S.all) = 0;
            end loop;
         end;
         Flush;
         exit when State (S.all) in Closed | Failed;
      end;
   end loop;
   New_Line;
   Put_Line ("state " & State (S.all)'Image & ", problem " & Sigillum.TLS.Failure (S.all)'Image
             & (if Sigillum.TLS.Failure (S.all) = Alert then ", alert" & Alert_Code (S.all)'Image else "")
             & "," & Shown'Image & " bytes of answer");
   Close_Socket (Socket);
end TLS_Get;
