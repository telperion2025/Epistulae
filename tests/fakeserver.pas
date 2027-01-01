{ Copyright (c) 2026 Andrew Christison. MIT licence, see LICENSE. }
{ A stand-in for a mail server, in a thread of the test program. It knows just
  enough IMAP for the client to talk to, and can misbehave on request. }
unit FakeServer;

{$mode objfpc}{$H+}

interface

uses
  Classes, SysUtils, ctypes, EpiOpenSSL;

type
  TTrick = (trNone, trNoStartTls, trTalkBeforeTls, trHangUp, trHugeLiteral, trByeAfterLogin);

  TFakeServer = class(TThread)
  private
    FListener: cint;
    FPort: Word;
    FCtx: PSSL_CTX;
    FImplicitTls: Boolean;
    FTrick: TTrick;
    FSocket: cint;
    FSsl: PSSL;
    FLog: string;
    procedure Secure;
    function ReadChunk(Count: Integer): RawByteString;
    function ReadLine(out Line: RawByteString): Boolean;
    procedure Send(const S: RawByteString);
    procedure Serve;
  protected
    procedure Execute; override;
  public
    { Certificate is the path of a .pem file with a .key file beside it. }
    constructor Create(const Certificate: string; ImplicitTls: Boolean; Trick: TTrick = trNone);
    destructor Destroy; override;
    property Port: Word read FPort;
    { Every command received. }
    property Log: string read FLog;
  end;

const
  User = 'me@example.com';
  Password = 'pass"w\rd';
  Header = 'From: =?utf-8?Q?Zo=C3=AB_Smith?= <zoe@example.com>'#13#10 +
    'To: me@example.com'#13#10 +
    'Date: Fri, 1 Jan 2027 13:10:58 +0000'#13#10 +
    'Subject: =?utf-8?B?UGxhbnMgZm9yIFNhdHVyZGF5IOKYgA==?='#13#10;
  Body = 'MIME-Version: 1.0'#13#10 +
    'Content-Type: multipart/mixed; boundary="b1"'#13#10#13#10 +
    '--b1'#13#10'Content-Type: text/plain; charset=iso-8859-1'#13#10 +
    'Content-Transfer-Encoding: quoted-printable'#13#10#13#10 +
    'Meet at the caf=E9.'#27'[31m'#13#10 +
    '--b1'#13#10'Content-Type: application/pdf; name="map.pdf"'#13#10 +
    'Content-Disposition: attachment; filename="map.pdf"'#13#10 +
    'Content-Transfer-Encoding: base64'#13#10#13#10'SGVsbG8='#13#10'--b1--'#13#10;

implementation

uses
  Sockets, BaseUnix, StrUtils;

var
  TLS_server_method: function: Pointer; cdecl;
  SSL_accept: function(Ssl: PSSL): cint; cdecl;
  SSL_CTX_use_certificate_chain_file: function(Ctx: PSSL_CTX; Name: PChar): cint; cdecl;
  SSL_CTX_use_PrivateKey_file: function(Ctx: PSSL_CTX; Name: PChar; Kind: cint): cint; cdecl;

constructor TFakeServer.Create(const Certificate: string; ImplicitTls: Boolean; Trick: TTrick);
var
  Address: TInetSockAddr;
  Len: TSockLen;
begin
  LoadOpenSSL;
  Pointer(TLS_server_method) := SslFunction('TLS_server_method');
  Pointer(SSL_accept) := SslFunction('SSL_accept');
  Pointer(SSL_CTX_use_certificate_chain_file) := SslFunction('SSL_CTX_use_certificate_chain_file');
  Pointer(SSL_CTX_use_PrivateKey_file) := SslFunction('SSL_CTX_use_PrivateKey_file');
  FCtx := SSL_CTX_new(TLS_server_method());
  if (SSL_CTX_use_certificate_chain_file(FCtx, PChar(Certificate)) <> 1) or
    (SSL_CTX_use_PrivateKey_file(FCtx, PChar(ChangeFileExt(Certificate, '.key')), 1) <> 1) then
    raise Exception.Create('The test certificate is missing: ' + Certificate);
  FImplicitTls := ImplicitTls;
  FTrick := Trick;
  FSocket := -1;
  FListener := fpSocket(AF_INET, SOCK_STREAM, 0);
  FillChar(Address, SizeOf(Address), 0);
  Address.sin_family := AF_INET;
  Address.sin_addr := StrToNetAddr('127.0.0.1');
  Len := SizeOf(Address);
  if (fpBind(FListener, @Address, Len) <> 0) or (fpListen(FListener, 5) <> 0)
    or (fpGetSockName(FListener, @Address, @Len) <> 0) then
    raise Exception.Create('The test server could not start.');
  FPort := NToHs(Address.sin_port);
  inherited Create(False);
end;

destructor TFakeServer.Destroy;
begin
  Terminate;
  { Execute looks every 50 ms whether it should end }
  inherited Destroy;
  fpClose(FListener);
  SSL_CTX_free(FCtx);
end;

procedure TFakeServer.Execute;
var
  Waiting: TFDSet;
  Time: TTimeVal;
  Limit: TTimeVal;
begin
  while not Terminated do
  begin
    fpFD_ZERO(Waiting);
    fpFD_SET(FListener, Waiting);
    Time.tv_sec := 0;
    Time.tv_usec := 50000;
    if fpSelect(FListener + 1, @Waiting, nil, nil, @Time) <= 0 then
      Continue;
    FSocket := fpAccept(FListener, nil, nil);
    Limit.tv_sec := 5;
    Limit.tv_usec := 0;
    fpSetSockOpt(FSocket, SOL_SOCKET, SO_RCVTIMEO, @Limit, SizeOf(Limit));
    FSsl := nil;
    try
      Serve;
    except
      on E: Exception do
        FLog := FLog + 'ended: ' + E.Message + LineEnding;
    end;
    if FSsl <> nil then
    begin
      SSL_shutdown(FSsl);
      SSL_free(FSsl);
    end;
    fpClose(FSocket);
  end;
end;

procedure TFakeServer.Secure;
var
  Ssl: PSSL;
begin
  Ssl := SSL_new(FCtx);
  SSL_set_fd(Ssl, FSocket);
  if SSL_accept(Ssl) <> 1 then
  begin
    SSL_free(Ssl);
    raise Exception.Create('no encryption');
  end;
  FSsl := Ssl;
end;

function TFakeServer.ReadChunk(Count: Integer): RawByteString;
var
  Got: cint;
begin
  Result := '';
  SetLength(Result, Count);
  if FSsl <> nil then
    Got := SSL_read(FSsl, @Result[1], Count)
  else
    Got := fpRecv(FSocket, @Result[1], Count, 0);
  if Got <= 0 then
    Got := 0;
  SetLength(Result, Got);
end;

function TFakeServer.ReadLine(out Line: RawByteString): Boolean;
var
  C: RawByteString;
begin
  Line := '';
  repeat
    C := ReadChunk(1);
    Line := Line + C;
  until (C = '') or (C = #10);
  Result := C <> '';
  Line := TrimRight(Line);
end;

procedure TFakeServer.Send(const S: RawByteString);
begin
  if FSsl <> nil then
    SSL_write(FSsl, @S[1], Length(S))
  else
    fpSend(FSocket, @S[1], Length(S), 0);
end;

procedure TFakeServer.Serve;
var
  Line, Tag, Command: RawByteString;

  procedure Done(const Text: string = 'OK done');
  begin
    Send(Tag + ' ' + Text + #13#10);
  end;

  procedure SendLiteral(const Before, Data, After: RawByteString);
  begin
    { in two halves, as networks do }
    Send(Before + '{' + IntToStr(Length(Data)) + '}'#13#10 + Copy(Data, 1, Length(Data) div 2));
    Send(Copy(Data, Length(Data) div 2 + 1, MaxInt) + After);
  end;

begin
  if FImplicitTls then
    Secure;
  Send('* OK [CAPABILITY IMAP4rev1] Ready (and waiting'#13#10);
  while ReadLine(Line) do
  begin
    FLog := FLog + Line + LineEnding;
    Tag := Copy2Space(Line);
    Command := Copy(Line, Length(Tag) + 2, MaxInt);
    if Command = 'CAPABILITY' then
    begin
      if (FTrick = trNoStartTls) then
        Send('* CAPABILITY IMAP4rev1'#13#10)
      else
        Send('* CAPABILITY IMAP4rev1 STARTTLS'#13#10);
      Done;
    end
    else if Command = 'STARTTLS' then
    begin
      if FTrick = trTalkBeforeTls then
      begin
        Done('OK go'#13#10'* OK injected');
        Exit;
      end;
      Done;
      Secure;
    end
    else if Pos('LOGIN ', Command) = 1 then
    begin
      if Command <> 'LOGIN "' + User + '" "pass\"w\\rd"' then
        Done('NO [AUTHENTICATIONFAILED] Invalid credentials (Failure)')
      else if FTrick = trByeAfterLogin then
        Send('* BYE shutting down'#13#10)
      else
        Done;
    end
    else if Command = 'LIST "" "*"' then
    begin
      Send('* LIST (\HasNoChildren) "/" "INBOX"'#13#10 +
        '* LIST (\HasChildren \Noselect) "/" "[Gmail]"'#13#10 +
        '* LIST (\HasNoChildren \Sent) "/" "[Gmail]/Sent Mail"'#13#10);
      SendLiteral('* LIST () NIL ', 'Caf&AOk- &- Co', #13#10);
      Done;
    end
    else if Pos('EXAMINE ', Command) = 1 then
    begin
      Send('* FLAGS (\Seen)'#13#10'* 2 EXISTS'#13#10'* OK [UIDVALIDITY 1] UIDs valid'#13#10);
      Done('OK [READ-ONLY] done');
    end
    else if Pos('FETCH ', Command) = 1 then
    begin
      SendLiteral('* 1 FETCH (UID 7 FLAGS (\Seen) RFC822.SIZE 900 BODY[HEADER.FIELDS (FROM TO DATE SUBJECT)] ',
        'From: a@example.com'#13#10'Subject: Old'#13#10#13#10, ')'#13#10);
      Send('* 3 EXISTS'#13#10'* 1 FETCH (FLAGS (\Seen))'#13#10);
      SendLiteral('* 2 FETCH (UID 9 FLAGS () RFC822.SIZE 1200 BODY[HEADER.FIELDS (FROM TO DATE SUBJECT)] ',
        Header + #13#10, ')'#13#10);
      Done;
    end
    else if Pos('UID FETCH 9 ', Command) = 1 then
    begin
      if FTrick = trHangUp then
      begin
        Send('* 2 FETCH (UID 9 BODY[] {5000}'#13#10'From: ');
        Exit;
      end;
      if FTrick = trHugeLiteral then
      begin
        Send('* 2 FETCH (UID 9 BODY[] {99999999999}'#13#10);
        Exit;
      end;
      SendLiteral('* 2 FETCH (UID 9 BODY[] ', Header + Body, ')'#13#10);
      Done;
    end
    else if Pos('UID FETCH ', Command) = 1 then
      Done
    else
      Done('BAD unknown command');
  end;
end;

end.
