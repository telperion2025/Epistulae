{ Copyright (c) 2026 Andrew Christison. MIT licence, see LICENSE. }
{ The command-line tool: signs in to Gmail and Proton and shows mail. It
  changes nothing in the mailboxes it reads. }
program Epistulae;

{$mode objfpc}{$H+}

uses
{$ifdef unix}
  cwstring, BaseUnix, termio,
{$endif}
  Classes, SysUtils, StrUtils,
  EpiOpenSSL, EpiConnection, EpiImap, EpiMessage, EpiAccounts, EpiPlatform;

const
  Version = '0.1';

type
  EUsage = class(Exception);

  TTool = class
  private
    FAccounts: TAccountFile;
    FArgs: TStringList;
    FTrace: Boolean;
    FTls: Boolean;
    FPort: Integer;
    FCount: Integer;
    procedure ShowTrace(const Line: string);
    procedure ReadArguments;
    function Arg(Index: Integer; const What: string): string;
    function AskPassword(const Prompt: string): string;
    function Connect(const Account: TAccount): TImapClient;
    function SignIn(const Account: TAccount; const Password: string): TImapClient;
    function SignedIn(const Name: string): TImapClient;
    procedure OpenFolder(Client: TImapClient; const Name: string);
    procedure ApproveCertificate(var Account: TAccount);
    procedure Add;
    procedure ListAccounts;
    procedure ListFolders;
    procedure ListMessages;
    procedure ShowMessage;
    procedure Remove;
    procedure ShowVersion;
  public
    constructor Create;
    destructor Destroy; override;
    procedure Run;
  end;

const
  Help =
    'Epistulae ' + Version + ', a mail reader.' + LineEnding + LineEnding +
    '  epistulae add gmail ADDRESS            add a Gmail account' + LineEnding +
    '  epistulae add proton ADDRESS           add a Proton account, through Proton Mail Bridge' + LineEnding +
    '  epistulae accounts                     list the accounts' + LineEnding +
    '  epistulae folders ACCOUNT              list the mailboxes of an account' + LineEnding +
    '  epistulae list ACCOUNT [MAILBOX]       list the newest messages' + LineEnding +
    '  epistulae show ACCOUNT [NUMBER] [MAILBOX]' + LineEnding +
    '                                         print a message, or the newest one' + LineEnding +
    '  epistulae remove ACCOUNT               forget an account and its password' + LineEnding +
    '  epistulae version                      versions, and where OpenSSL was found' + LineEnding + LineEnding +
    'ACCOUNT is an address, or "gmail" or "proton" if there is one such account.' + LineEnding +
    'MAILBOX is a name from "folders"; without one, In is used.' + LineEnding + LineEnding +
    '  --count N      with list: how many messages (20)' + LineEnding +
    '  --port N       with add proton: the IMAP port Bridge shows (1143)' + LineEnding +
    '  --ssl          with add proton: Bridge is set to SSL instead of STARTTLS' + LineEnding +
    '  --trace        show what is said to the server, without the password';

constructor TTool.Create;
begin
  inherited Create;
  FAccounts := TAccountFile.Create(SettingsFolder);
  FArgs := TStringList.Create;
  FPort := 0;
  FCount := 20;
end;

destructor TTool.Destroy;
begin
  FArgs.Free;
  FAccounts.Free;
  inherited Destroy;
end;

procedure TTool.ShowTrace(const Line: string);
begin
  WriteLn(StdErr, Harmless(Line, False));
end;

procedure TTool.ReadArguments;
var
  I: Integer;

  function Number(const Name: string; Max: Integer): Integer;
  begin
    Inc(I);
    Result := StrToIntDef(ParamStr(I), 0);
    if (Result < 1) or (Result > Max) then
      raise EUsage.CreateFmt('%s needs a number from 1 to %d.', [Name, Max]);
  end;

begin
  I := 1;
  while I <= ParamCount do
  begin
    case ParamStr(I) of
      '--trace': FTrace := True;
      '--ssl': FTls := True;
      '--port': FPort := Number('--port', 65535);
      '--count': FCount := Number('--count', 10000);
      '--help', '-h': FArgs.Insert(0, 'help');
    else
      if Pos('--', ParamStr(I)) = 1 then
        raise EUsage.CreateFmt('There is no option %s.', [ParamStr(I)]);
      FArgs.Add(ParamStr(I));
    end;
    Inc(I);
  end;
end;

function TTool.Arg(Index: Integer; const What: string): string;
begin
  if Index >= FArgs.Count then
    raise EUsage.CreateFmt('"epistulae %s" needs %s.', [FArgs[0], What]);
  Result := FArgs[Index];
end;

function TTool.AskPassword(const Prompt: string): string;
var
  Before, Silent: TermIOS;
  Terminal: Boolean;
begin
  Terminal := IsATTY(StdInputHandle) = 1;
  if Terminal then
  begin
    Write(StdErr, Prompt);
    TCGetAttr(StdInputHandle, Before);
    Silent := Before;
    Silent.c_lflag := Silent.c_lflag and not ECHO;
    TCSetAttr(StdInputHandle, TCSANOW, Silent);
  end;
  try
    ReadLn(Result);
  finally
    if Terminal then
    begin
      TCSetAttr(StdInputHandle, TCSANOW, Before);
      WriteLn(StdErr);
    end;
  end;
  if Trim(Result) = '' then
    raise EUsage.Create('No password was given.');
end;

function TTool.Connect(const Account: TAccount): TImapClient;
var
  Trace: TImapTrace;
begin
  Trace := nil;
  if FTrace then
    Trace := @ShowTrace;
  if (Account.Provider = pvProton) and (Account.Certificate = '') then
    raise EAccount.CreateFmt('Bridge''s certificate was not approved yet. Run "epistulae add proton %s".',
      [Account.Address]);
  try
    Result := TImapClient.Create(Account.Host, Account.Port, Account.Security, Account.Certificate, Trace);
  except
    on E: ECertificate do
    begin
      if Account.Provider = pvProton then
        E.Message := E.Message + LineEnding + 'If you reinstalled or reset Proton Mail Bridge, run "epistulae add proton '
          + Account.Address + '" to approve the new one.';
      raise;
    end;
    on E: EConnection do
    begin
      if Account.Provider = pvProton then
        E.Message := E.Message + LineEnding + 'Is Proton Mail Bridge running, and is '
          + IntToStr(Account.Port) + ' the IMAP port it shows?';
      raise;
    end;
  end;
end;

function TTool.SignIn(const Account: TAccount; const Password: string): TImapClient;
begin
  Result := Connect(Account);
  try
    Result.Login(Account.Address, Password);
  except
    on E: EImapLogin do
    begin
      Result.Free;
      if Account.Provider = pvGmail then
        E.Message := E.Message + LineEnding
          + 'Gmail needs an app password here, not your usual one. Make one at' + LineEnding
          + 'https://myaccount.google.com/apppasswords (2-Step Verification must be on).'
      else
        E.Message := E.Message + LineEnding
          + 'Use the password Proton Mail Bridge shows for this account, not your Proton password.';
      raise;
    end;
    on E: Exception do
    begin
      Result.Free;
      raise;
    end;
  end;
end;

function TTool.SignedIn(const Name: string): TImapClient;
var
  Account: TAccount;
  Password: string;
begin
  Account := FAccounts.Find(Name);
  if not FindPassword(Account.Address, Password) then
    Password := CleanPassword(Account.Provider, AskPassword('Password for ' + Account.Address + ': '));
  Result := SignIn(Account, Password);
end;

procedure TTool.OpenFolder(Client: TImapClient; const Name: string);
var
  Folder: TImapFolder;
begin
  if (Name = '') or SameText(Name, 'In') then
  begin
    Client.Open('INBOX');
    Exit;
  end;
  for Folder in Client.Folders do
    if Folder.Selectable and (SameText(Folder.Name, Name) or SameText(Folder.RawName, Name)) then
    begin
      Client.Open(Folder.RawName);
      Exit;
    end;
  raise EUsage.CreateFmt('There is no mailbox "%s". "epistulae folders" lists them.', [Name]);
end;

{ Bridge makes its own certificate, which no authority vouches for. The person
  approves it once, and from then on only that certificate is accepted. }
procedure TTool.ApproveCertificate(var Account: TAccount);
var
  Answer: string;
begin
  Account.Certificate := NoPinYet;
  try
    Connect(Account).Free;
  except
    on E: ECertificate do
      Account.Certificate := E.Fingerprint;
  end;
  if Account.Certificate = NoPinYet then
    raise EAccount.Create('Bridge showed no certificate.');
  WriteLn(StdErr, 'The mail server on this computer, port ', Account.Port, ', shows a certificate with this');
  WriteLn(StdErr, 'SHA-256 fingerprint:');
  WriteLn(StdErr);
  WriteLn(StdErr, '  ', Copy(Account.Certificate, 1, 47));
  WriteLn(StdErr, '  ', Copy(Account.Certificate, 49, 47));
  WriteLn(StdErr);
  WriteLn(StdErr, 'It should be Proton Mail Bridge. To be certain, compare it with the certificate');
  WriteLn(StdErr, 'Bridge can export in its settings.');
  Write(StdErr, 'Trust it from now on? (yes/no) ');
  ReadLn(Answer);
  if not (SameText(Trim(Answer), 'yes') or SameText(Trim(Answer), 'y')) then
    raise EAccount.Create('The certificate was not approved, so the account was not added.');
end;

procedure TTool.Add;
var
  Account: TAccount;
  Client: TImapClient;
  Provider, Password: string;
begin
  Provider := LowerCase(Arg(1, '"gmail" or "proton" and an address'));
  if Provider = 'gmail' then
  begin
    if (FPort <> 0) or FTls then
      raise EUsage.Create('--port and --ssl are only for Proton accounts.');
    Account := GmailAccount(Arg(2, 'an address after "gmail"'));
    Password := AskPassword('App password for ' + Account.Address + ': ');
  end
  else if Provider = 'proton' then
  begin
    Account := ProtonAccount(Arg(2, 'an address after "proton"'));
    if FPort <> 0 then
      Account.Port := FPort;
    if FTls then
      Account.Security := isTls;
    ApproveCertificate(Account);
    Password := AskPassword('Password Bridge shows for ' + Account.Address + ': ');
  end
  else
    raise EUsage.CreateFmt('"%s" is not a provider. Use "gmail" or "proton".', [Provider]);
  Password := CleanPassword(Account.Provider, Password);
  Client := SignIn(Account, Password);
  try
    Client.Open('INBOX');
    KeepPassword(Account.Address, Password);
    FAccounts.Save(Account);
    WriteLn('Signed in to ', Account.Address, ' over ', Client.Connection.TlsVersion, '. In holds ',
      Client.Messages, ' messages.');
{$push}{$warn 6018 off}  { one branch is never reached, which one depends on the system }
    if CanKeepPasswords then
      WriteLn('The password is in your Keychain.')
    else
      WriteLn('This system has no Keychain, so the password will be asked for each time.');
{$pop}
  finally
    Client.Free;
  end;
end;

procedure TTool.ListAccounts;
var
  Accounts: TAccounts;
  Account: TAccount;
begin
  Accounts := FAccounts.All;
  if Length(Accounts) = 0 then
    WriteLn('There are no accounts yet. "epistulae add gmail ADDRESS" adds one.');
  for Account in Accounts do
    WriteLn(Account.Address, '  (', ProviderNames[Account.Provider], ', ', Account.Host, ':', Account.Port, ')');
end;

procedure TTool.ListFolders;
var
  Client: TImapClient;
  Folder: TImapFolder;
begin
  Client := SignedIn(Arg(1, 'an account'));
  try
    for Folder in Client.Folders do
      if Folder.Selectable then
        if Folder.Use <> '' then
          WriteLn(Harmless(Folder.Name, False), '  (', Folder.Use, ')')
        else
          WriteLn(Harmless(Folder.Name, False));
  finally
    Client.Free;
  end;
end;

{ 'Fri, 01 Jan 2027 13:10:58 +0000' becomes '01 Jan 2027 13:10'. }
function ShortDate(const Date: string): string;
var
  Comma: Integer;
begin
  Comma := Pos(',', Date);
  Result := Trim(Copy(Date, Comma + 1, MaxInt));
  Result := ExtractWord(1, Result, [' ']) + ' ' + ExtractWord(2, Result, [' ']) + ' '
    + ExtractWord(3, Result, [' ']) + ' ' + Copy(ExtractWord(4, Result, [' ']), 1, 5);
  if Length(Result) = 16 then
    Result := '0' + Result;
end;

{ Cuts or fills to a number of characters, which UTF-8 makes more than bytes. }
function Column(const S: string; Width: Integer): string;
var
  I, Seen: Integer;
begin
  Seen := 0;
  for I := 1 to Length(S) do
    if Ord(S[I]) and $C0 <> $80 then
    begin
      Inc(Seen);
      if Seen > Width then
        Exit(Copy(S, 1, I - 1));
    end;
  Result := S + StringOfChar(' ', Width - Seen);
end;

procedure TTool.ListMessages;
var
  Client: TImapClient;
  Summary: TImapSummary;
  Part: TMailPart;
  Mark, Mailbox: string;
begin
  Mailbox := '';
  if FArgs.Count > 2 then
    Mailbox := FArgs[2];
  Client := SignedIn(Arg(1, 'an account'));
  try
    OpenFolder(Client, Mailbox);
    for Summary in Client.Newest(FCount) do
    begin
      Part := TMailPart.Create(Summary.Header);
      try
        Mark := '*';
        if Summary.Seen then
          Mark := ' ';
        WriteLn(Mark, ' ', Summary.Uid: 7, '  ', Column(Harmless(ShortDate(Part.Field('Date')), False), 17), '  ',
          Column(Harmless(Correspondent(Part.Field('From')), False), 24), '  ',
          Harmless(Part.Field('Subject'), False));
      finally
        Part.Free;
      end;
    end;
    WriteLn(Client.Messages, ' messages in all. * marks unread ones.');
  finally
    Client.Free;
  end;
end;

procedure TTool.ShowMessage;
const
  Shown: array[0..4] of string = ('From', 'To', 'Cc', 'Date', 'Subject');
var
  Client: TImapClient;
  Newest: TImapSummaries;
  Part: TMailPart;
  Attachment: TAttachment;
  Uid: LongWord;
  Mailbox, Name: string;
begin
  Arg(1, 'an account');
  Uid := 0;
  Mailbox := '';
  if FArgs.Count > 2 then
    if not TryStrToDWord(FArgs[2], Uid) then
      Mailbox := FArgs[2]
    else if FArgs.Count > 3 then
      Mailbox := FArgs[3];
  Client := SignedIn(FArgs[1]);
  try
    OpenFolder(Client, Mailbox);
    if Uid = 0 then
    begin
      Newest := Client.Newest(1);
      if Length(Newest) = 0 then
      begin
        WriteLn('The mailbox is empty.');
        Exit;
      end;
      Uid := Newest[High(Newest)].Uid;
    end;
    Part := TMailPart.Create(Client.Message(Uid));
    try
      for Name in Shown do
        if Part.Field(Name) <> '' then
          WriteLn(Name, ': ', Harmless(Part.Field(Name), False));
      WriteLn;
      WriteLn(Harmless(Part.ReadableText));
      for Attachment in Part.Attachments do
        WriteLn('[Attached: ', Harmless(Attachment.Name, False), ', ', Harmless(Attachment.MediaType, False), ', ',
          (Attachment.Size + 1023) div 1024, 'K]');
    finally
      Part.Free;
    end;
  finally
    Client.Free;
  end;
end;

procedure TTool.Remove;
var
  Account: TAccount;
begin
  Account := FAccounts.Find(Arg(1, 'an account'));
  ForgetPassword(Account.Address);
  FAccounts.Remove(Account.Address);
  WriteLn(Account.Address, ' was removed from this computer. Its mail is untouched.');
end;

procedure TTool.ShowVersion;
begin
  LoadOpenSSL;
  WriteLn('Epistulae ', Version, ', built with Free Pascal ', {$I %FPCVERSION%}, ' for ', {$I %FPCTARGETCPU%},
    '-', {$I %FPCTARGETOS%});
  WriteLn(OpenSSL_version(0), ', from ', OpenSSLPath);
end;

procedure TTool.Run;
begin
  ReadArguments;
  if FArgs.Count = 0 then
    FArgs.Add('help');
  case LowerCase(FArgs[0]) of
    'add': Add;
    'accounts': ListAccounts;
    'folders': ListFolders;
    'list': ListMessages;
    'show': ShowMessage;
    'remove': Remove;
    'version': ShowVersion;
    'help': WriteLn(Help);
  else
    raise EUsage.CreateFmt('There is no command "%s". "epistulae help" lists them.', [FArgs[0]]);
  end;
end;

var
  Tool: TTool;
begin
  Tool := TTool.Create;
  try
    try
      Tool.Run;
    except
      on E: Exception do
      begin
        WriteLn(StdErr, Harmless(E.Message));
        ExitCode := 1;
      end;
    end;
  finally
    Tool.Free;
  end;
end.
