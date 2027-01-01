{ Copyright (c) 2026 Andrew Christison. MIT licence, see LICENSE. }
{ What differs from one system to another: where settings live, and where
  passwords are kept. On the Mac that is the Keychain. Elsewhere nothing keeps
  them yet, and the program asks each time. }
unit EpiPlatform;

{$mode objfpc}{$H+}

interface

uses
  SysUtils;

type
  EKeychain = class(Exception);

const
  CanKeepPasswords = {$ifdef darwin}True{$else}False{$endif};

{ The environment variable EPISTULAE_HOME overrides the usual place. }
function SettingsFolder: string;
{ False if there is no password for the account. }
function FindPassword(const Account: string; out Password: string): Boolean;
procedure KeepPassword(const Account, Password: string);
procedure ForgetPassword(const Account: string);

implementation

function SettingsFolder: string;
begin
  Result := GetEnvironmentVariable('EPISTULAE_HOME');
  if Result <> '' then
    Exit;
{$ifdef darwin}
  Result := GetUserDir + 'Library/Application Support/Epistulae';
{$else}
  Result := GetUserDir + '.config/epistulae';
{$endif}
end;

{$ifdef darwin}
{$linkframework Security}
{$linkframework CoreFoundation}

const
  Service = 'Epistulae';
  errSecItemNotFound = -25300;
  errSecUserCanceled = -128;
  errSecAuthFailed = -25293;

function SecKeychainFindGenericPassword(Keychain: Pointer; ServiceLen: UInt32; ServiceName: PChar;
  AccountLen: UInt32; AccountName: PChar; PasswordLen: PUInt32; PasswordData: PPointer;
  Item: PPointer): Int32; cdecl; external name 'SecKeychainFindGenericPassword';
function SecKeychainAddGenericPassword(Keychain: Pointer; ServiceLen: UInt32; ServiceName: PChar;
  AccountLen: UInt32; AccountName: PChar; PasswordLen: UInt32; PasswordData: Pointer;
  Item: PPointer): Int32; cdecl; external name 'SecKeychainAddGenericPassword';
function SecKeychainItemModifyContent(Item, Attributes: Pointer; Len: UInt32;
  Data: Pointer): Int32; cdecl; external name 'SecKeychainItemModifyContent';
function SecKeychainItemDelete(Item: Pointer): Int32; cdecl; external name 'SecKeychainItemDelete';
function SecKeychainItemFreeContent(Attributes, Data: Pointer): Int32;
  cdecl; external name 'SecKeychainItemFreeContent';
procedure CFRelease(Item: Pointer); cdecl; external name 'CFRelease';

procedure Check(Status: Int32);
begin
  if Status = 0 then
    Exit;
  if (Status = errSecUserCanceled) or (Status = errSecAuthFailed) then
    raise EKeychain.Create('Access to the Keychain was not allowed.');
  raise EKeychain.CreateFmt('The Keychain reported error %d.', [Status]);
end;

{ The entry for the account, or nil. The caller releases it. }
function FindItem(const Account: string): Pointer;
var
  Status: Int32;
begin
  Result := nil;
  Status := SecKeychainFindGenericPassword(nil, Length(Service), Service,
    Length(Account), PChar(Account), nil, nil, @Result);
  if Status = errSecItemNotFound then
    Exit(nil);
  Check(Status);
end;

function FindPassword(const Account: string; out Password: string): Boolean;
var
  Status: Int32;
  Len: UInt32;
  Data: Pointer;
begin
  Password := '';
  Len := 0;
  Data := nil;
  Status := SecKeychainFindGenericPassword(nil, Length(Service), Service,
    Length(Account), PChar(Account), @Len, @Data, nil);
  if Status = errSecItemNotFound then
    Exit(False);
  Check(Status);
  SetString(Password, PChar(Data), Len);
  SecKeychainItemFreeContent(nil, Data);
  Result := True;
end;

procedure KeepPassword(const Account, Password: string);
var
  Item: Pointer;
begin
  Item := FindItem(Account);
  if Item = nil then
  begin
    Check(SecKeychainAddGenericPassword(nil, Length(Service), Service,
      Length(Account), PChar(Account), Length(Password), PChar(Password), nil));
    Exit;
  end;
  try
    Check(SecKeychainItemModifyContent(Item, nil, Length(Password), PChar(Password)));
  finally
    CFRelease(Item);
  end;
end;

procedure ForgetPassword(const Account: string);
var
  Item: Pointer;
begin
  Item := FindItem(Account);
  if Item = nil then
    Exit;
  try
    Check(SecKeychainItemDelete(Item));
  finally
    CFRelease(Item);
  end;
end;

{$else}

function FindPassword(const Account: string; out Password: string): Boolean;
begin
  Password := '';
  Result := False;
end;

procedure KeepPassword(const Account, Password: string);
begin
end;

procedure ForgetPassword(const Account: string);
begin
end;

{$endif}

end.
