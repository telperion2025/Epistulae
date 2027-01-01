{ Copyright (c) 2026 Andrew Christison. MIT licence, see LICENSE. }
{ An encrypted connection to a mail server.

  A server is trusted in one of two ways. Ordinary servers such as Gmail's
  must show a certificate that a known authority vouches for and that carries
  the server's name. Proton Mail Bridge makes its own certificate, which no
  authority knows, so for Bridge the fingerprint of the certificate the person
  approved is compared instead. }
unit EpiConnection;

{$mode objfpc}{$H+}

interface

uses
  Classes, SysUtils, ctypes, EpiOpenSSL;

type
  EConnection = class(Exception);

  { The server's certificate is not the approved one. Nothing was sent to it. }
  ECertificate = class(EConnection)
  public
    Fingerprint: string;
  end;

  TMailConnection = class
  private
    FHost: string;
    FSocket: cint;
    FCtx: PSSL_CTX;
    FSsl: PSSL;
    FBuffer: array[0..16383] of Byte;
    FPos, FEnd: Integer;
    procedure Fail(const Doing: string; Ret: cint);
    procedure Fill;
    procedure CheckTrust(const Pinned: string);
    procedure LoadAuthorities;
  public
    constructor Create(const Host: string; Port: Word; TimeoutSeconds: Integer = 30);
    destructor Destroy; override;
    { Turns encryption on. With an empty Pinned the certificate must be valid
      for the host; otherwise its fingerprint must be Pinned. }
    procedure StartTls(const Pinned: string = '');
    { One line, without its line end. }
    function ReadLine: RawByteString;
    function ReadBytes(Count: Integer): RawByteString;
    procedure Write(const Data: RawByteString);
    function Encrypted: Boolean;
    { Such as 'TLSv1.3'. }
    function TlsVersion: string;
    { SHA-256 of the server's certificate, as 'AB:CD:...'. }
    function CertificateFingerprint: string;
    property Host: string read FHost;
  end;

const
  { A pin that no certificate has: StartTls then always raises ECertificate
    with the fingerprint, so that it can be shown and approved. }
  NoPinYet = 'none';

implementation

uses
  BaseUnix, Unix, Sockets;

const
  MaxLine = 1024 * 1024;
  SSL_CTRL_SET_TLSEXT_HOSTNAME = 55;
  SSL_CTRL_SET_MIN_PROTO_VERSION = 123;
  TLS1_2_VERSION = $0303;

type
  { Free Pascal's own name lookup reads the Unix configuration files and knows
    only IPv4, so the system's getaddrinfo is called directly. The last fields
    are in a different order on the Mac. }
  PAddrInfo = ^TAddrInfo;
  PPAddrInfo = ^PAddrInfo;
  TAddrInfo = record
    ai_flags, ai_family, ai_socktype, ai_protocol: cint;
    ai_addrlen: cuint;
{$ifdef darwin}
    ai_canonname: PChar;
    ai_addr: PSockAddr;
{$else}
    ai_addr: PSockAddr;
    ai_canonname: PChar;
{$endif}
    ai_next: PAddrInfo;
  end;

{$linklib c}
function c_getaddrinfo(Node, Service: PChar; Hints: PAddrInfo; Res: PPAddrInfo): cint;
  cdecl; external 'c' name 'getaddrinfo';
procedure c_freeaddrinfo(Res: PAddrInfo); cdecl; external 'c' name 'freeaddrinfo';

constructor TMailConnection.Create(const Host: string; Port: Word; TimeoutSeconds: Integer);
var
  Hints: TAddrInfo;
  List, Item: PAddrInfo;
  Limit: TTimeVal;
  Error: cint;
begin
  inherited Create;
  FHost := Host;
  FSocket := -1;
  Error := 0;
  FillChar(Hints, SizeOf(Hints), 0);
  Hints.ai_socktype := SOCK_STREAM;
  List := nil;
  if c_getaddrinfo(PChar(Host), PChar(IntToStr(Port)), @Hints, @List) <> 0 then
    raise EConnection.CreateFmt('There is no address for %s. Is this computer online?', [Host]);
  try
    Limit.tv_sec := TimeoutSeconds;
    Limit.tv_usec := 0;
    Item := List;
    while Item <> nil do
    begin
      FSocket := fpSocket(Item^.ai_family, Item^.ai_socktype, Item^.ai_protocol);
      if FSocket >= 0 then
      begin
        fpSetSockOpt(FSocket, SOL_SOCKET, SO_RCVTIMEO, @Limit, SizeOf(Limit));
        fpSetSockOpt(FSocket, SOL_SOCKET, SO_SNDTIMEO, @Limit, SizeOf(Limit));
        if fpConnect(FSocket, Item^.ai_addr, Item^.ai_addrlen) = 0 then
          Exit;
        Error := SocketError;
        fpClose(FSocket);
        FSocket := -1;
      end;
      Item := Item^.ai_next;
    end;
  finally
    c_freeaddrinfo(List);
  end;
  raise EConnection.CreateFmt('Could not connect to %s, port %d: %s.',
    [Host, Port, SysErrorMessage(Error)]);
end;

destructor TMailConnection.Destroy;
begin
  if FSsl <> nil then
  begin
    SSL_shutdown(FSsl);
    SSL_free(FSsl);
  end;
  if FCtx <> nil then
    SSL_CTX_free(FCtx);
  if FSocket >= 0 then
    fpClose(FSocket);
  inherited Destroy;
end;

procedure TMailConnection.Fail(const Doing: string; Ret: cint);
var
  Kind, Error: cint;
  Why: string;
begin
  Error := fpGetErrno;
  Why := '';
  if FSsl <> nil then
  begin
    Kind := SSL_get_error(FSsl, Ret);
    if Kind = SSL_ERROR_ZERO_RETURN then
      Why := 'the server closed the connection'
    else if Kind = SSL_ERROR_SSL then
      Why := TakeOpenSSLError;
  end;
  if Why = '' then
    if Error = ESysEAGAIN then
      Why := 'the server did not answer in time'
    else if (Ret = 0) or (Error = 0) then
      Why := 'the server closed the connection'
    else
      Why := SysErrorMessage(Error);
  raise EConnection.CreateFmt('%s %s failed: %s.', [Doing, FHost, Why]);
end;

{ The list of authorities comes from the system, not from OpenSSL's own copy,
  whose place depends on where the library was built. }
procedure TMailConnection.LoadAuthorities;
const
  Places: array[0..2] of string = ('/etc/ssl/cert.pem',
    '/etc/ssl/certs/ca-certificates.crt', '/etc/pki/tls/certs/ca-bundle.crt');
var
  Place: string;

  procedure Load(const FileName: string);
  begin
    if SSL_CTX_load_verify_locations(FCtx, PChar(FileName), nil) <> 1 then
      raise EConnection.CreateFmt('The certificate authorities in %s could not be read: %s.',
        [FileName, TakeOpenSSLError]);
  end;

begin
  { the variable OpenSSL itself uses for a list of one's own }
  Place := GetEnvironmentVariable('SSL_CERT_FILE');
  if Place <> '' then
  begin
    Load(Place);
    Exit;
  end;
  for Place in Places do
    if FileExists(Place) then
    begin
      Load(Place);
      Exit;
    end;
  raise EConnection.Create('This computer has no list of certificate authorities.');
end;

procedure TMailConnection.StartTls(const Pinned: string);
var
  Ret: cint;
begin
  if Encrypted then
    raise EConnection.Create('The connection is already encrypted.');
  { Anything received before encryption could come from someone in between, and
    must not be taken for the server's first encrypted words. }
  if FPos < FEnd then
    raise EConnection.CreateFmt('%s sent data before encryption began, so the connection was dropped.',
      [FHost]);
  LoadOpenSSL;
  ERR_clear_error();
  FCtx := SSL_CTX_new(TLS_client_method());
  if FCtx = nil then
    raise EConnection.Create('OpenSSL could not start: ' + TakeOpenSSLError);
  if SSL_CTX_ctrl(FCtx, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_2_VERSION, nil) <> 1 then
    raise EConnection.Create('OpenSSL could not be limited to TLS 1.2 and later.');
  if Pinned = '' then
  begin
    LoadAuthorities;
    SSL_CTX_set_verify(FCtx, SSL_VERIFY_PEER, nil);
  end
  else
    SSL_CTX_set_verify(FCtx, SSL_VERIFY_NONE, nil);  { CheckTrust compares the pin }
  FSsl := SSL_new(FCtx);
  if (FSsl = nil) or (SSL_set_fd(FSsl, FSocket) <> 1) or (SSL_set1_host(FSsl, PChar(FHost)) <> 1) then
    raise EConnection.Create('OpenSSL could not prepare the connection: ' + TakeOpenSSLError);
  SSL_ctrl(FSsl, SSL_CTRL_SET_TLSEXT_HOSTNAME, 0, PChar(FHost));
  Ret := SSL_connect(FSsl);
  if Ret <> 1 then
  begin
    if Pinned = '' then
      CheckTrust('');
    Fail('Securing the connection to', Ret);
  end;
  CheckTrust(Pinned);
end;

procedure TMailConnection.CheckTrust(const Pinned: string);
var
  Verdict: clong;
  Problem: ECertificate;
begin
  if Pinned = '' then
  begin
    Verdict := SSL_get_verify_result(FSsl);
    if Verdict = X509_V_OK then
      Exit;
    Problem := ECertificate.CreateFmt('The certificate of %s is not valid (%s), so nothing was sent.',
      [FHost, X509_verify_cert_error_string(Verdict)]);
  end
  else
  begin
    if SameText(CertificateFingerprint, Pinned) then
      Exit;
    Problem := ECertificate.CreateFmt('The certificate of %s is not the one you approved, so nothing was sent.',
      [FHost]);
    Problem.Fingerprint := CertificateFingerprint;
  end;
  raise Problem;
end;

function TMailConnection.Encrypted: Boolean;
begin
  Result := FSsl <> nil;
end;

function TMailConnection.TlsVersion: string;
begin
  if Encrypted then
    Result := SSL_get_version(FSsl)
  else
    Result := '';
end;

function TMailConnection.CertificateFingerprint: string;
var
  Cert: PX509;
  Digest: array[0..63] of Byte;
  Len: cuint;
  I: Integer;
begin
  Result := '';
  if not Encrypted then
    Exit;
  Cert := SSL_get1_peer_certificate(FSsl);
  if Cert = nil then
    raise EConnection.CreateFmt('%s showed no certificate.', [FHost]);
  try
    Len := 0;
    if X509_digest(Cert, EVP_sha256(), @Digest[0], Len) <> 1 then
      raise EConnection.Create('The certificate could not be read: ' + TakeOpenSSLError);
    for I := 0 to Integer(Len) - 1 do
    begin
      if I > 0 then
        Result := Result + ':';
      Result := Result + HexStr(Digest[I], 2);
    end;
  finally
    X509_free(Cert);
  end;
end;

procedure TMailConnection.Fill;
var
  Got: cint;
begin
  if Encrypted then
  begin
    ERR_clear_error();
    Got := SSL_read(FSsl, @FBuffer[0], SizeOf(FBuffer));
  end
  else
    repeat
      Got := fpRecv(FSocket, @FBuffer[0], SizeOf(FBuffer), 0);
    until (Got >= 0) or (fpGetErrno <> ESysEINTR);
  if Got <= 0 then
    Fail('Reading from', Got);
  FPos := 0;
  FEnd := Got;
end;

function TMailConnection.ReadLine: RawByteString;
var
  Start, Old: Integer;
  Found: Boolean;
begin
  Result := '';
  repeat
    if FPos >= FEnd then
      Fill;
    Start := FPos;
    while (FPos < FEnd) and (FBuffer[FPos] <> 10) do
      Inc(FPos);
    Found := FPos < FEnd;
    Old := Length(Result);
    if Old + FPos - Start > MaxLine then
      raise EConnection.CreateFmt('%s sent a line that is too long.', [FHost]);
    if FPos > Start then
    begin
      SetLength(Result, Old + FPos - Start);
      Move(FBuffer[Start], Result[Old + 1], FPos - Start);
    end;
    if Found then
      Inc(FPos);
  until Found;
  if (Result <> '') and (Result[Length(Result)] = #13) then
    SetLength(Result, Length(Result) - 1);
end;

function TMailConnection.ReadBytes(Count: Integer): RawByteString;
var
  Done, Part: Integer;
begin
  Result := '';
  SetLength(Result, Count);
  Done := 0;
  while Done < Count do
  begin
    if FPos >= FEnd then
      Fill;
    Part := FEnd - FPos;
    if Part > Count - Done then
      Part := Count - Done;
    Move(FBuffer[FPos], Result[Done + 1], Part);
    Inc(FPos, Part);
    Inc(Done, Part);
  end;
end;

procedure TMailConnection.Write(const Data: RawByteString);
var
  Done: Integer;
  Put: cint;
begin
  Done := 0;
  while Done < Length(Data) do
  begin
    if Encrypted then
    begin
      ERR_clear_error();
      Put := SSL_write(FSsl, @Data[Done + 1], Length(Data) - Done);
    end
    else
      Put := fpSend(FSocket, @Data[Done + 1], Length(Data) - Done, 0);
    if Put <= 0 then
      Fail('Writing to', Put);
    Inc(Done, Put);
  end;
end;

initialization
  { a server that hangs up must give an error, not end the program }
  fpSignal(SIGPIPE, SignalHandler(SIG_IGN));
end.
