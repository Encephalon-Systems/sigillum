--  A TLS 1.3 client (RFC 8446), with no I/O of its own: the caller moves
--  bytes between it and the network, and gives it randomness and the time.
--
--  Begin starts a handshake and leaves a ClientHello to send. Then, in a
--  loop: Receive what the network gave, Take what is to be sent, and once
--  the session is Open, Send and Read application data.
--
--  It offers TLS 1.3 only, X25519 only, the three TLS 1.3 ciphers
--  (ChaCha20-Poly1305 first), and checks the server's certificate chain
--  against the caller's trusted roots and host name before any data is
--  read or sent. No resumption, no early data, no client certificates.
with Interfaces;
with Sigillum.SHA2;
with Sigillum.X509;

package Sigillum.TLS with SPARK_Mode is

   --  The trusted roots: certificates one after another in Data.
   Max_Roots      : constant := 512;
   Max_Root_Bytes : constant := 1_048_576;

   type Trust_Store is record
      Data  : Byte_Array (1 .. Max_Root_Bytes) := [others => 0];
      Used  : Natural range 0 .. Max_Root_Bytes := 0;
      Roots : X509.Certificates (1 .. Max_Roots);
      Count : Natural range 0 .. Max_Roots := 0;
   end record;

   --  Adds one root in DER; Ok is False if it cannot be read or there is
   --  no room.
   procedure Add_Root (Store : in out Trust_Store; Certificate : Byte_Array; Ok : out Boolean);

   type Phase is (Idle, Handshaking, Open, Closed, Failed);

   type Problem is
     (None,
      Malformed,            --  the server sent something TLS 1.3 does not allow
      Unsupported,          --  the server wants what is not offered (TLS 1.2, another group ...)
      Untrusted,            --  its certificate chain does not reach a trusted root
      Wrong_Host,           --  its certificate is for other names
      Expired,              --  its certificate is out of date
      Bad_Signature,        --  it did not prove it holds its certificate's key
      Bad_Finished,         --  its Finished message is wrong: the handshake was tampered with
      Bad_Record,           --  a record failed its authentication
      Alert,                --  the server ended it with an alert
      Too_Large);           --  a message is larger than this client keeps

   type Session is limited private;

   function State (S : Session) return Phase;
   function Failure (S : Session) return Problem;
   function Alert_Code (S : Session) return Byte;   --  the server's alert, when Failure is Alert

   --  Starts a handshake with Host (lower-case ASCII), with 32 fresh random
   --  bytes for the hello, 32 for the session id and 32 for the X25519
   --  secret. Now is for the certificates' dates.
   procedure Begin_Handshake
     (S : in out Session; Host : String; Hello_Random, Session_Id, Secret : Byte_Array; Now : X509.Time)
   with Pre => Hello_Random'Length = 32 and then Session_Id'Length = 32 and then Secret'Length = 32
               and then Host'Length in 1 .. 253;

   --  Bytes from the network; Used of them were taken. Fewer than all are
   --  taken only while received application data waits to be Read: Read
   --  it, then give the rest again.
   procedure Receive (S : in out Session; Trust : Trust_Store; Data : Byte_Array; Used : out Natural);

   --  Bytes to send to the network, at most Buffer'Length of them.
   procedure Take (S : in out Session; Buffer : out Byte_Array; Length : out Natural);
   function Pending (S : Session) return Natural;

   --  Application data to send, once Open.
   procedure Send (S : in out Session; Data : Byte_Array; Ok : out Boolean);

   --  Application data received, at most Buffer'Length of it.
   procedure Read (S : in out Session; Buffer : out Byte_Array; Length : out Natural);
   function Readable (S : Session) return Natural;

   --  Ends the session with close_notify.
   procedure Close (S : in out Session);

   --  The cipher suite chosen, e.g. 16#1303#, for the curious.
   function Suite (S : Session) return Natural;

private

   Max_Record     : constant := 16_384 + 256;   --  RFC 8446, 5.2
   Max_Handshake  : constant := 65_536;         --  the largest handshake message kept
   Max_Out        : constant := 4 * (Max_Record + 5);
   Max_Plain      : constant := 4 * 16_384;
   Max_Secret     : constant := SHA2.Max_Digest;

   type Cipher_Kind is (None, ChaCha, AES_128, AES_256);

   type Direction is record
      Cipher   : Cipher_Kind := None;
      Key      : Byte_Array (0 .. 31) := [others => 0];
      IV       : Byte_Array (0 .. 11) := [others => 0];
      Sequence : Interfaces.Unsigned_64 := 0;
      Secret   : Byte_Array (0 .. Max_Secret - 1) := [others => 0];   --  the traffic secret, for key updates
   end record;

   type Session is limited record
      Phase_Now   : Phase := Idle;
      Why         : Problem := None;
      Alert_Got   : Byte := 0;
      Host        : String (1 .. 253) := [others => ' '];
      Host_Length : Natural range 0 .. 253 := 0;
      Now         : X509.Time := 0;
      Secret      : Byte_Array (0 .. 31) := [others => 0];   --  X25519
      Session_Id  : Byte_Array (0 .. 31) := [others => 0];
      Hash        : SHA2.Algorithm := SHA2.SHA_256;
      Suite_Code  : Natural := 0;
      Transcript  : SHA2.Context;
      Hello       : Byte_Array (0 .. 1023) := [others => 0];   --  the ClientHello, until the hash is known
      Hello_Size  : Natural range 0 .. 1024 := 0;
      Step        : Natural := 0;   --  which handshake message is expected next
      Asked_Certificate : Boolean := False;   --  the server sent CertificateRequest
      Handshake_Secret, Master_Secret : Byte_Array (0 .. Max_Secret - 1) := [others => 0];
      Client_HS, Server_HS : Byte_Array (0 .. Max_Secret - 1) := [others => 0];
      Reading, Writing : Direction;
      Leaf_First, Leaf_Last : Natural := 0;      --  the server's certificate, in Certificates
      Leaf        : X509.Certificate;
      Certificates : Byte_Array (0 .. Max_Handshake - 1) := [others => 0];
      Cert_Size   : Natural range 0 .. Max_Handshake := 0;
      --  Bytes from the network not yet made into records.
      Incoming    : Byte_Array (0 .. Max_Record + 4) := [others => 0];
      In_Size     : Natural range 0 .. Max_Record + 5 := 0;
      --  Handshake messages not yet whole.
      Messages    : Byte_Array (0 .. Max_Handshake + 3) := [others => 0];
      Msg_Size    : Natural range 0 .. Max_Handshake + 4 := 0;
      --  Bytes for the network.
      Outgoing    : Byte_Array (0 .. Max_Out - 1) := [others => 0];
      Out_Size    : Natural range 0 .. Max_Out := 0;
      --  Application data received.
      Plain       : Byte_Array (0 .. Max_Plain - 1) := [others => 0];
      Plain_Size  : Natural range 0 .. Max_Plain := 0;
   end record;

   function State (S : Session) return Phase is (S.Phase_Now);
   function Failure (S : Session) return Problem is (S.Why);
   function Alert_Code (S : Session) return Byte is (S.Alert_Got);
   function Pending (S : Session) return Natural is (S.Out_Size);
   function Readable (S : Session) return Natural is (S.Plain_Size);
   function Suite (S : Session) return Natural is (S.Suite_Code);

end Sigillum.TLS;
