{ Copyright (c) 2026 Andrew Christison. MIT licence, see LICENSE. }
unit TestImap;

{$mode objfpc}{$H+}

interface

uses
  fpcunit, testregistry, Classes, SysUtils, EpiConnection, EpiImap, EpiAccounts, FakeServer;

type
  TImapTest = class(TTestCase)
  private
    FServer: TFakeServer;
    FClient: TImapClient;
    FTrace: string;
    procedure Trace(const Line: string);
    procedure Serve(const Certificate: string; ImplicitTls: Boolean; Trick: TTrick = trNone);
    procedure Connect(const Host: string; Security: TImapSecurity; const Pin: string = '');
    procedure ConnectToBridge;
    procedure Refused(const Host: string; Security: TImapSecurity; const Pin: string;
      Kind: ExceptClass);
  protected
    procedure TearDown; override;
  published
    procedure ReadsMail;
    procedure TraceHidesPassword;
    procedure WrongPassword;
    procedure UnknownAuthority;
    procedure WrongName;
    procedure BridgeNeedsApproval;
    procedure BridgeApproved;
    procedure BridgeWithTls;
    procedure NoEncryptionOffered;
    procedure WordsBeforeEncryption;
    procedure ServerHangsUp;
    procedure HugeMessage;
    procedure ServerSaysGoodbye;
    procedure NobodyThere;
    procedure Strings;
    procedure MailboxNames;
    procedure AccountFile;
  end;

type
  { Only runs when EPISTULAE_TEST_NETWORK is set: looks at Gmail's real server,
    with this system's own list of authorities, and signs in to nothing. }
  TNetworkTest = class(TTestCase)
  published
    procedure GmailIsTrusted;
  end;

function CertificateFile(const Name: string): string;

implementation

function CertificateFile(const Name: string): string;
begin
  Result := ExtractFilePath(ParamStr(0)) + 'certs/' + Name + '.pem';
end;

procedure TImapTest.Trace(const Line: string);
begin
  FTrace := FTrace + Line + LineEnding;
end;

procedure TImapTest.Serve(const Certificate: string; ImplicitTls: Boolean; Trick: TTrick);
begin
  FServer := TFakeServer.Create(CertificateFile(Certificate), ImplicitTls, Trick);
end;

procedure TImapTest.TearDown;
begin
  FreeAndNil(FClient);
  FreeAndNil(FServer);
  FTrace := '';
end;

procedure TImapTest.Connect(const Host: string; Security: TImapSecurity; const Pin: string);
begin
  FClient := TImapClient.Create(Host, FServer.Port, Security, Pin, @Trace);
end;

procedure TImapTest.ConnectToBridge;
var
  Pin: string;
begin
  Pin := '';
  try
    Connect('127.0.0.1', isStartTls, NoPinYet);
  except
    on E: ECertificate do
      Pin := E.Fingerprint;
  end;
  AssertEquals('a SHA-256 fingerprint', 95, Length(Pin));
  Connect('127.0.0.1', isStartTls, Pin);
end;

procedure TImapTest.Refused(const Host: string; Security: TImapSecurity; const Pin: string;
  Kind: ExceptClass);
begin
  try
    Connect(Host, Security, Pin);
  except
    on E: Exception do
    begin
      if not (E is Kind) then
        Fail(E.ClassName + ': ' + E.Message);
      AssertEquals('no password was sent', 0, Pos('LOGIN', FServer.Log));
      Exit;
    end;
  end;
  Fail('The connection was accepted.');
end;

procedure TImapTest.ReadsMail;
var
  Folders: TImapFolders;
  Newest: TImapSummaries;
begin
  Serve('good', True);
  Connect('localhost', isTls);
  FClient.Login(User, Password);
  Folders := FClient.Folders;
  AssertEquals(4, Length(Folders));
  AssertEquals('In', Folders[0].Name);
  AssertFalse(Folders[1].Selectable);
  AssertEquals('Sent', Folders[2].Use);
  AssertEquals('Café & Co', Folders[3].Name);
  FClient.Open('INBOX');
  AssertEquals(2, FClient.Messages);
  Newest := FClient.Newest(20);
  AssertEquals(2, Length(Newest));
  AssertEquals(7, Newest[0].Uid);
  AssertTrue(Newest[0].Seen);
  AssertEquals(9, Newest[1].Uid);
  AssertFalse(Newest[1].Seen);
  AssertEquals(1200, Newest[1].Size);
  AssertEquals(Header + #13#10, Newest[1].Header);
  AssertEquals(Header + Body, FClient.Message(9));
  try
    FClient.Message(8);
    Fail('There is no message 8.');
  except
    on E: EImap do;
  end;
  AssertEquals('the mailbox is opened for reading only', 0, Pos('SELECT', FServer.Log));
end;

procedure TImapTest.TraceHidesPassword;
begin
  Serve('good', True);
  Connect('localhost', isTls);
  FClient.Login(User, Password);
  AssertTrue(Pos('LOGIN me@example.com', FTrace) > 0);
  AssertEquals(0, Pos('pass"', FTrace));
  AssertEquals(0, Pos('pass\', FTrace));
end;

procedure TImapTest.WrongPassword;
begin
  Serve('good', True);
  Connect('localhost', isTls);
  try
    FClient.Login(User, 'wrong');
    Fail('A wrong password was accepted.');
  except
    on E: EImapLogin do
      AssertTrue(Pos('Invalid credentials', E.Message) > 0);
  end;
end;

procedure TImapTest.UnknownAuthority;
begin
  Serve('bridge', True);
  Refused('localhost', isTls, '', ECertificate);
end;

procedure TImapTest.WrongName;
begin
  Serve('othername', True);
  Refused('localhost', isTls, '', ECertificate);
end;

procedure TImapTest.BridgeNeedsApproval;
begin
  Serve('bridge', False);
  Refused('127.0.0.1', isStartTls, NoPinYet, ECertificate);
end;

procedure TImapTest.BridgeApproved;
begin
  Serve('bridge', False);
  ConnectToBridge;
  FClient.Login(User, Password);
  FClient.Open('INBOX');
  AssertEquals(2, FClient.Messages);
end;

procedure TImapTest.BridgeWithTls;
begin
  Serve('bridge', True);
  Refused('127.0.0.1', isTls, NoPinYet, ECertificate);
end;

procedure TImapTest.NoEncryptionOffered;
begin
  Serve('bridge', False, trNoStartTls);
  Refused('127.0.0.1', isStartTls, NoPinYet, EImap);
end;

procedure TImapTest.WordsBeforeEncryption;
begin
  Serve('bridge', False, trTalkBeforeTls);
  Refused('127.0.0.1', isStartTls, NoPinYet, EConnection);
end;

procedure TImapTest.ServerHangsUp;
begin
  Serve('good', True, trHangUp);
  Connect('localhost', isTls);
  FClient.Login(User, Password);
  FClient.Open('INBOX');
  try
    FClient.Message(9);
    Fail('Half a message was taken for a whole one.');
  except
    on E: EConnection do;
  end;
end;

procedure TImapTest.HugeMessage;
begin
  Serve('good', True, trHugeLiteral);
  Connect('localhost', isTls);
  FClient.Login(User, Password);
  try
    FClient.Message(9);
    Fail('A message of 100 GB was accepted.');
  except
    on E: EImap do;
  end;
end;

procedure TImapTest.ServerSaysGoodbye;
begin
  Serve('good', True, trByeAfterLogin);
  Connect('localhost', isTls);
  try
    FClient.Login(User, Password);
    Fail('The server had ended the connection.');
  except
    on E: EImap do
      AssertTrue(Pos('shutting down', E.Message) > 0);
  end;
end;

procedure TImapTest.NobodyThere;
var
  Port: Word;
begin
  Serve('good', True);
  Port := FServer.Port;
  FreeAndNil(FServer);
  try
    FClient := TImapClient.Create('127.0.0.1', Port, isTls);
    Fail('Nobody was listening.');
  except
    on E: EConnection do
      AssertTrue(E.Message, Pos('Could not connect', E.Message) = 1);
  end;
end;

procedure TImapTest.Strings;
begin
  AssertEquals('"a b"', ImapString('a b'));
  AssertEquals('"\"\\"', ImapString('"\'));
  AssertEquals('{2}'#13#10'é', ImapString('é'));
end;

procedure TImapTest.MailboxNames;
begin
  AssertEquals('Café', DecodeMailboxName('Caf&AOk-'));
  AssertEquals('日本語', DecodeMailboxName('&ZeVnLIqe-'));
  AssertEquals('A & B', DecodeMailboxName('A &- B'));
  AssertEquals('cut short', 'a', DecodeMailboxName('a&'));
end;

procedure TImapTest.AccountFile;
var
  Accounts: TAccountFile;
  Account: TAccount;
  Folder: string;
begin
  Folder := ExtractFilePath(ParamStr(0)) + 'accounts-test';
  DeleteFile(Folder + '/accounts.ini');
  Accounts := TAccountFile.Create(Folder);
  try
    AssertEquals(0, Length(Accounts.All));
    Accounts.Save(GmailAccount('Me@Gmail.com'));
    Account := ProtonAccount('me@proton.me');
    Account.Port := 1144;
    Account.Certificate := 'AB:CD';
    Accounts.Save(Account);
    AssertEquals('me@gmail.com', Accounts.Find('gmail').Address);
    Account := Accounts.Find('ME@proton.me');
    AssertEquals(1144, Account.Port);
    AssertEquals('AB:CD', Account.Certificate);
    AssertTrue(Account.Security = isStartTls);
    Accounts.Save(GmailAccount('work@example.com'));
    try
      Accounts.Find('gmail');
      Fail('Two accounts match.');
    except
      on E: EAccount do;
    end;
    Accounts.Remove('work@example.com');
    AssertEquals(2, Length(Accounts.All));
    try
      GmailAccount('not an address');
      Fail('That is not an address.');
    except
      on E: EAccount do;
    end;
  finally
    Accounts.Free;
  end;
  AssertEquals('abcdefgh', CleanPassword(pvGmail, ' abcd efgh '));
  AssertEquals('ab cd', CleanPassword(pvProton, 'ab cd'));
end;

procedure TNetworkTest.GmailIsTrusted;
var
  Account: TAccount;
  Client: TImapClient;
begin
  if GetEnvironmentVariable('EPISTULAE_TEST_NETWORK') = '' then
    Ignore('EPISTULAE_TEST_NETWORK is not set.');
  Account := GmailAccount('nobody@gmail.com');
  Client := TImapClient.Create(Account.Host, Account.Port, Account.Security);
  try
    AssertTrue(Client.Connection.Encrypted);
  finally
    Client.Free;
  end;
end;

initialization
  RegisterTest(TImapTest);
  RegisterTest(TNetworkTest);
end.
