{ Copyright (c) 2026 Andrew Christison. MIT licence, see LICENSE. }
{ The few OpenSSL functions Epistulae uses, loaded when first needed.

  Free Pascal's own openssl unit looks for unversioned library names. On a Mac
  that finds a system stub which stops the program, so the library is looked
  for here by full path: first beside the program, where the packaged app
  keeps its own copy, and then where Homebrew and Linux put it. }
unit EpiOpenSSL;

{$mode objfpc}{$H+}

interface

uses
  ctypes, SysUtils;

type
  PSSL = Pointer;
  PSSL_CTX = Pointer;
  PX509 = Pointer;

  EOpenSSL = class(Exception);

const
  SSL_VERIFY_NONE = 0;
  SSL_VERIFY_PEER = 1;
  SSL_ERROR_SSL = 1;
  SSL_ERROR_SYSCALL = 5;
  SSL_ERROR_ZERO_RETURN = 6;
  X509_V_OK = 0;

var
  TLS_client_method: function: Pointer; cdecl;
  SSL_CTX_new: function(Method: Pointer): PSSL_CTX; cdecl;
  SSL_CTX_free: procedure(Ctx: PSSL_CTX); cdecl;
  SSL_CTX_ctrl: function(Ctx: PSSL_CTX; Cmd: cint; Larg: clong; Parg: Pointer): clong; cdecl;
  SSL_CTX_set_verify: procedure(Ctx: PSSL_CTX; Mode: cint; Callback: Pointer); cdecl;
  SSL_CTX_load_verify_locations: function(Ctx: PSSL_CTX; CAFile, CAPath: PChar): cint; cdecl;
  SSL_new: function(Ctx: PSSL_CTX): PSSL; cdecl;
  SSL_free: procedure(Ssl: PSSL); cdecl;
  SSL_set_fd: function(Ssl: PSSL; Fd: cint): cint; cdecl;
  SSL_ctrl: function(Ssl: PSSL; Cmd: cint; Larg: clong; Parg: Pointer): clong; cdecl;
  SSL_set1_host: function(Ssl: PSSL; Host: PChar): cint; cdecl;
  SSL_connect: function(Ssl: PSSL): cint; cdecl;
  SSL_read: function(Ssl: PSSL; Buf: Pointer; Num: cint): cint; cdecl;
  SSL_write: function(Ssl: PSSL; Buf: Pointer; Num: cint): cint; cdecl;
  SSL_shutdown: function(Ssl: PSSL): cint; cdecl;
  SSL_get_error: function(Ssl: PSSL; Ret: cint): cint; cdecl;
  SSL_get_verify_result: function(Ssl: PSSL): clong; cdecl;
  SSL_get_version: function(Ssl: PSSL): PChar; cdecl;
  { the caller frees the result }
  SSL_get1_peer_certificate: function(Ssl: PSSL): PX509; cdecl;
  X509_free: procedure(Cert: PX509); cdecl;
  X509_digest: function(Cert: PX509; HashType: Pointer; Md: PByte; var Len: cuint): cint; cdecl;
  X509_verify_cert_error_string: function(N: clong): PChar; cdecl;
  EVP_sha256: function: Pointer; cdecl;
  ERR_get_error: function: culong; cdecl;
  ERR_clear_error: procedure; cdecl;
  ERR_error_string_n: procedure(E: culong; Buf: PChar; Len: csize_t); cdecl;
  OpenSSL_version: function(T: cint): PChar; cdecl;

{ Loads the library, or raises EOpenSSL. Safe to call again. }
procedure LoadOpenSSL;
{ For units that need more functions than the ones above. }
function SslFunction(const Name: string): Pointer;
{ The file the library was loaded from. }
function OpenSSLPath: string;
{ The oldest error OpenSSL recorded, in words; empty if there is none. }
function TakeOpenSSLError: string;

implementation

uses
  dynlibs;

const
{$ifdef darwin}
  SslName = 'libssl.3.dylib';
  CryptoName = 'libcrypto.3.dylib';
  OtherFolders: array[0..1] of string = (
    '/opt/homebrew/opt/openssl@3/lib/', '/usr/local/opt/openssl@3/lib/');
{$else}
  SslName = 'libssl.so.3';
  CryptoName = 'libcrypto.so.3';
  { an empty folder leaves the search to the system }
  OtherFolders: array[0..0] of string = ('');
{$endif}

var
  SslLib: TLibHandle = NilHandle;
  CryptoLib: TLibHandle = NilHandle;
  LoadedFrom: string = '';

function Find(Lib: TLibHandle; const Name: string): Pointer;
begin
  Result := GetProcedureAddress(Lib, Name);
  if Result = nil then
    raise EOpenSSL.CreateFmt('The OpenSSL library at %s lacks %s.', [LoadedFrom, Name]);
end;

function SslFunction(const Name: string): Pointer;
begin
  LoadOpenSSL;
  Result := Find(SslLib, Name);
end;

function TryFolder(const Folder: string): Boolean;
begin
  Result := False;
  if (Folder <> '') and not FileExists(Folder + SslName) then
    Exit;
  { libssl needs libcrypto, so libcrypto goes first }
  CryptoLib := LoadLibrary(Folder + CryptoName);
  if CryptoLib = NilHandle then
    Exit;
  SslLib := LoadLibrary(Folder + SslName);
  if SslLib = NilHandle then
  begin
    UnloadLibrary(CryptoLib);
    CryptoLib := NilHandle;
    Exit;
  end;
  LoadedFrom := Folder + SslName;
  Result := True;
end;

function OpenLibrary: Boolean;
var
  Folder: string;
begin
  Result := TryFolder(ExtractFilePath(ExpandFileName(ParamStr(0))));
  if not Result then
    for Folder in OtherFolders do
      if TryFolder(Folder) then
        Exit(True);
end;

procedure LoadOpenSSL;
begin
  if SslLib <> NilHandle then
    Exit;
  if not OpenLibrary then
    raise EOpenSSL.Create('OpenSSL 3 was not found. On a Mac, "brew install openssl@3" installs it.');
  Pointer(TLS_client_method) := Find(SslLib, 'TLS_client_method');
  Pointer(SSL_CTX_new) := Find(SslLib, 'SSL_CTX_new');
  Pointer(SSL_CTX_free) := Find(SslLib, 'SSL_CTX_free');
  Pointer(SSL_CTX_ctrl) := Find(SslLib, 'SSL_CTX_ctrl');
  Pointer(SSL_CTX_set_verify) := Find(SslLib, 'SSL_CTX_set_verify');
  Pointer(SSL_CTX_load_verify_locations) := Find(SslLib, 'SSL_CTX_load_verify_locations');
  Pointer(SSL_new) := Find(SslLib, 'SSL_new');
  Pointer(SSL_free) := Find(SslLib, 'SSL_free');
  Pointer(SSL_set_fd) := Find(SslLib, 'SSL_set_fd');
  Pointer(SSL_ctrl) := Find(SslLib, 'SSL_ctrl');
  Pointer(SSL_set1_host) := Find(SslLib, 'SSL_set1_host');
  Pointer(SSL_connect) := Find(SslLib, 'SSL_connect');
  Pointer(SSL_read) := Find(SslLib, 'SSL_read');
  Pointer(SSL_write) := Find(SslLib, 'SSL_write');
  Pointer(SSL_shutdown) := Find(SslLib, 'SSL_shutdown');
  Pointer(SSL_get_error) := Find(SslLib, 'SSL_get_error');
  Pointer(SSL_get_verify_result) := Find(SslLib, 'SSL_get_verify_result');
  Pointer(SSL_get_version) := Find(SslLib, 'SSL_get_version');
  Pointer(SSL_get1_peer_certificate) := Find(SslLib, 'SSL_get1_peer_certificate');
  Pointer(X509_free) := Find(CryptoLib, 'X509_free');
  Pointer(X509_digest) := Find(CryptoLib, 'X509_digest');
  Pointer(X509_verify_cert_error_string) := Find(CryptoLib, 'X509_verify_cert_error_string');
  Pointer(EVP_sha256) := Find(CryptoLib, 'EVP_sha256');
  Pointer(ERR_get_error) := Find(CryptoLib, 'ERR_get_error');
  Pointer(ERR_clear_error) := Find(CryptoLib, 'ERR_clear_error');
  Pointer(ERR_error_string_n) := Find(CryptoLib, 'ERR_error_string_n');
  Pointer(OpenSSL_version) := Find(CryptoLib, 'OpenSSL_version');
end;

function OpenSSLPath: string;
begin
  Result := LoadedFrom;
end;

function TakeOpenSSLError: string;
var
  Code: culong;
  Buf: array[0..255] of Char;
begin
  Code := ERR_get_error();
  if Code = 0 then
    Exit('');
  ERR_error_string_n(Code, @Buf, SizeOf(Buf));
  Result := PChar(@Buf);
  ERR_clear_error();
end;

end.
