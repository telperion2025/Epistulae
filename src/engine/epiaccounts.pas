{ Copyright (c) 2026 Andrew Christison. MIT licence, see LICENSE. }
{ The mail accounts and how to reach them. Passwords are not kept here. }
unit EpiAccounts;

{$mode objfpc}{$H+}

interface

uses
  Classes, SysUtils, IniFiles, EpiImap;

type
  EAccount = class(Exception);

  TProvider = (pvGmail, pvProton);

  TAccount = record
    Address: string;
    Provider: TProvider;
    Host: string;
    Port: Word;
    Security: TImapSecurity;
    { The fingerprint the person approved; only for Proton Mail Bridge. }
    Certificate: string;
  end;
  TAccounts = array of TAccount;

  TAccountFile = class
  private
    FFileName: string;
    function Open: TIniFile;
  public
    constructor Create(const Folder: string);
    function All: TAccounts;
    { Finds an account by its address, or by 'gmail' or 'proton' when there is
      only one such account. }
    function Find(const Name: string): TAccount;
    procedure Save(const Account: TAccount);
    procedure Remove(const Address: string);
  end;

const
  ProviderNames: array[TProvider] of string = ('gmail', 'proton');
  BridgeHost = '127.0.0.1';
  BridgePort = 1143;

function GmailAccount(const Address: string): TAccount;
function ProtonAccount(const Address: string): TAccount;
{ Google shows an app password in groups of four, but the spaces are not part
  of it. }
function CleanPassword(Provider: TProvider; const Password: string): string;

implementation

const
  SecurityNames: array[TImapSecurity] of string = ('tls', 'starttls');

procedure CheckAddress(const Address: string);
var
  C: Char;
begin
  for C in Address do
    if (C <= ' ') or (C in ['[', ']', '=']) then
      raise EAccount.CreateFmt('"%s" is not an email address.', [Address]);
  if (Pos('@', Address) < 2) or (Pos('@', Address) = Length(Address)) then
    raise EAccount.CreateFmt('"%s" is not an email address.', [Address]);
end;

function GmailAccount(const Address: string): TAccount;
begin
  CheckAddress(Address);
  Result.Address := LowerCase(Address);
  Result.Provider := pvGmail;
  Result.Host := 'imap.gmail.com';
  Result.Port := 993;
  Result.Security := isTls;
  Result.Certificate := '';
end;

function ProtonAccount(const Address: string): TAccount;
begin
  CheckAddress(Address);
  Result.Address := LowerCase(Address);
  Result.Provider := pvProton;
  Result.Host := BridgeHost;
  Result.Port := BridgePort;
  Result.Security := isStartTls;
  Result.Certificate := '';
end;

function CleanPassword(Provider: TProvider; const Password: string): string;
begin
  Result := Trim(Password);
  if Provider = pvGmail then
    Result := StringReplace(Result, ' ', '', [rfReplaceAll]);
end;

constructor TAccountFile.Create(const Folder: string);
begin
  inherited Create;
  FFileName := IncludeTrailingPathDelimiter(Folder) + 'accounts.ini';
end;

function TAccountFile.Open: TIniFile;
begin
  Result := TIniFile.Create(FFileName);
end;

function TAccountFile.All: TAccounts;
var
  Ini: TIniFile;
  Names: TStringList;
  Name, Provider: string;
  Account: TAccount;
begin
  Result := nil;
  Names := TStringList.Create;
  Ini := Open;
  try
    Ini.ReadSections(Names);
    for Name in Names do
    begin
      Provider := Ini.ReadString(Name, 'provider', '');
      if Provider = ProviderNames[pvGmail] then
        Account := GmailAccount(Name)
      else if Provider = ProviderNames[pvProton] then
        Account := ProtonAccount(Name)
      else
        raise EAccount.CreateFmt('%s names an unknown provider "%s" for %s.', [FFileName, Provider, Name]);
      Account.Host := Ini.ReadString(Name, 'host', Account.Host);
      Account.Port := Ini.ReadInteger(Name, 'port', Account.Port);
      if Ini.ReadString(Name, 'security', SecurityNames[Account.Security]) = SecurityNames[isTls] then
        Account.Security := isTls
      else
        Account.Security := isStartTls;
      Account.Certificate := Ini.ReadString(Name, 'certificate', '');
      SetLength(Result, Length(Result) + 1);
      Result[High(Result)] := Account;
    end;
  finally
    Ini.Free;
    Names.Free;
  end;
end;

function TAccountFile.Find(const Name: string): TAccount;
var
  Accounts: TAccounts;
  Account: TAccount;
  Matches: Integer;
begin
  Accounts := All;
  Matches := 0;
  for Account in Accounts do
  begin
    if SameText(Account.Address, Name) then
      Exit(Account);
    if SameText(ProviderNames[Account.Provider], Name) then
    begin
      Inc(Matches);
      Result := Account;
    end;
  end;
  if Matches > 1 then
    raise EAccount.CreateFmt('There are %d %s accounts. Give the address of one.', [Matches, LowerCase(Name)]);
  if Matches = 0 then
    raise EAccount.CreateFmt('There is no account "%s". "epistulae accounts" lists them.', [Name]);
end;

procedure TAccountFile.Save(const Account: TAccount);
var
  Ini: TIniFile;
begin
  if not ForceDirectories(ExtractFileDir(FFileName)) then
    raise EAccount.CreateFmt('The folder %s could not be made.', [ExtractFileDir(FFileName)]);
  Ini := Open;
  try
    Ini.WriteString(Account.Address, 'provider', ProviderNames[Account.Provider]);
    Ini.WriteString(Account.Address, 'host', Account.Host);
    Ini.WriteInteger(Account.Address, 'port', Account.Port);
    Ini.WriteString(Account.Address, 'security', SecurityNames[Account.Security]);
    if Account.Certificate <> '' then
      Ini.WriteString(Account.Address, 'certificate', Account.Certificate);
  finally
    Ini.Free;
  end;
end;

procedure TAccountFile.Remove(const Address: string);
var
  Ini: TIniFile;
begin
  Ini := Open;
  try
    Ini.EraseSection(Address);
  finally
    Ini.Free;
  end;
end;

end.
