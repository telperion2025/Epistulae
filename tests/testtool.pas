{ Copyright (c) 2026 Andrew Christison. MIT licence, see LICENSE. }
{ Runs the finished command-line tool against the stand-in server. }
unit TestTool;

{$mode objfpc}{$H+}

interface

uses
  fpcunit, testregistry, Classes, SysUtils, Process, EpiAccounts, EpiImap, EpiPlatform,
  FakeServer, TestImap;

type
  TToolTest = class(TTestCase)
  private
    FServer: TFakeServer;
    FHome: string;
    FErrors: string;
    function RunTool(const Arguments: array of string; const Input: string; Expected: Integer = 0): string;
  protected
    procedure SetUp; override;
    procedure TearDown; override;
  published
    procedure AddAndReadProton;
    procedure ApprovalDeclined;
    procedure WrongPasswordIsNotKept;
    procedure BridgeChangesItsCertificate;
    procedure ReadsGmail;
    procedure Mistakes;
    procedure KeepsPasswords;
  end;

implementation

procedure TToolTest.SetUp;
begin
  FHome := ExtractFilePath(ParamStr(0)) + 'tool-test';
  DeleteFile(FHome + '/accounts.ini');
  ForgetPassword(User);
end;

procedure TToolTest.TearDown;
begin
  FreeAndNil(FServer);
  ForgetPassword(User);
end;

function TToolTest.RunTool(const Arguments: array of string; const Input: string; Expected: Integer): string;
var
  Tool: TProcess;
  Argument: string;
  Output, Errors: TStringStream;
  Buffer: array[0..4095] of Byte;
  I, Count: Integer;
begin
  Tool := TProcess.Create(nil);
  Output := TStringStream.Create('');
  Errors := TStringStream.Create('');
  try
    Tool.Executable := ExtractFilePath(ParamStr(0)) + 'epistulae';
    for Argument in Arguments do
      Tool.Parameters.Add(Argument);
    for I := 1 to GetEnvironmentVariableCount do
      Tool.Environment.Add(GetEnvironmentString(I));
    Tool.Environment.Values['EPISTULAE_HOME'] := FHome;
    Tool.Options := [poUsePipes];
    Tool.Execute;
    if Input <> '' then
      Tool.Input.Write(Input[1], Length(Input));
    Tool.CloseInput;
    repeat
      Count := Tool.Output.Read(Buffer, SizeOf(Buffer));
      Output.Write(Buffer, Count);
    until Count <= 0;
    repeat
      Count := Tool.Stderr.Read(Buffer, SizeOf(Buffer));
      Errors.Write(Buffer, Count);
    until Count <= 0;
    Tool.WaitOnExit;
    Result := Output.DataString;
    FErrors := Errors.DataString;
    { ExitCode loses the number in Free Pascal 3.2.2 }
    AssertEquals(FErrors, Expected, Ord(Tool.ExitStatus <> 0));
  finally
    Errors.Free;
    Output.Free;
    Tool.Free;
  end;
end;

{ Where the Keychain keeps the password, the extra input is never read. }
procedure TToolTest.AddAndReadProton;
var
  Output: string;
begin
  FServer := TFakeServer.Create(CertificateFile('bridge'), False);
  Output := RunTool(['add', 'proton', User, '--port', IntToStr(FServer.Port)], 'yes'#10 + Password + #10);
  AssertTrue(Output, Pos('In holds 2 messages.', Output) > 0);
  Output := RunTool(['accounts'], '');
  AssertTrue(Output, Pos(User + '  (proton', Output) = 1);
  Output := RunTool(['folders', 'proton'], Password + #10);
  AssertTrue(Output, Pos('In'#10'[Gmail]/Sent Mail  (Sent)'#10'Café & Co'#10, Output) = 1);
  Output := RunTool(['list', 'proton'], Password + #10);
  AssertTrue(Output, Pos('*       9  01 Jan 2027 13:10  Zoë Smith                 Plans for Saturday ☀'#10, Output) > 0);
  Output := RunTool(['show', 'proton'], Password + #10);
  AssertEquals('From: Zoë Smith <zoe@example.com>'#10'To: me@example.com'#10 +
    'Date: Fri, 1 Jan 2027 13:10:58 +0000'#10'Subject: Plans for Saturday ☀'#10#10 +
    'Meet at the café.[31m'#10'[Attached: map.pdf, application/pdf, 1K]'#10, Output);
  AssertEquals(Output, RunTool(['show', 'proton', '9', 'café & co'], Password + #10));
  RunTool(['show', 'proton', '8'], Password + #10, 1);
  RunTool(['list', 'proton', 'Nowhere'], Password + #10, 1);
  RunTool(['remove', 'proton'], '');
  AssertTrue(Pos('no accounts', RunTool(['accounts'], '')) > 0);
end;

procedure TToolTest.ApprovalDeclined;
begin
  FServer := TFakeServer.Create(CertificateFile('bridge'), False);
  RunTool(['add', 'proton', User, '--port', IntToStr(FServer.Port)], 'no'#10, 1);
  AssertEquals(0, Pos('LOGIN', FServer.Log));
  AssertTrue(Pos('no accounts', RunTool(['accounts'], '')) > 0);
end;

procedure TToolTest.WrongPasswordIsNotKept;
var
  Kept: string;
begin
  FServer := TFakeServer.Create(CertificateFile('bridge'), False);
  RunTool(['add', 'proton', User, '--port', IntToStr(FServer.Port)], 'yes'#10'wrong'#10, 1);
  AssertTrue(FErrors, Pos('not your Proton password', FErrors) > 0);
  AssertTrue(Pos('no accounts', RunTool(['accounts'], '')) > 0);
  AssertFalse(FindPassword(User, Kept));
end;

procedure TToolTest.BridgeChangesItsCertificate;
var
  Accounts: TAccountFile;
  Account: TAccount;
begin
  FServer := TFakeServer.Create(CertificateFile('bridge'), False);
  Account := ProtonAccount(User);
  Account.Port := FServer.Port;
  Account.Certificate := 'AB:CD';
  Accounts := TAccountFile.Create(FHome);
  Accounts.Save(Account);
  Accounts.Free;
  RunTool(['list', 'proton'], Password + #10, 1);
  AssertTrue(FErrors, Pos('not the one you approved', FErrors) > 0);
  AssertEquals(0, Pos('LOGIN', FServer.Log));
end;

procedure TToolTest.ReadsGmail;
var
  Accounts: TAccountFile;
  Account: TAccount;
  Output: string;
begin
  FServer := TFakeServer.Create(CertificateFile('good'), True);
  Account := GmailAccount(User);
  Account.Host := 'localhost';
  Account.Port := FServer.Port;
  Accounts := TAccountFile.Create(FHome);
  Accounts.Save(Account);
  Accounts.Free;
  Output := RunTool(['list', 'gmail', '--count', '5'], Password + #10);
  AssertTrue(Output, Pos('Plans for Saturday', Output) > 0);
  RunTool(['list', 'gmail'], 'wrong'#10, 1);
  AssertTrue(FErrors, Pos('apppasswords', FErrors) > 0);
end;

procedure TToolTest.Mistakes;
begin
  RunTool(['nonsense'], '', 1);
  RunTool(['list'], '', 1);
  RunTool(['list', 'gmail'], '', 1);
  RunTool(['list', 'gmail', '--count', '0'], '', 1);
  RunTool(['add', 'hotmail', User], '', 1);
  RunTool(['add', 'gmail'], '', 1);
  RunTool(['accounts', '--what'], '', 1);
  AssertTrue(Pos('add gmail', RunTool(['--help'], '')) > 0);
end;

procedure TToolTest.KeepsPasswords;
var
  Kept: string;
begin
  if not CanKeepPasswords then
    Ignore('This system has no Keychain.');
  AssertFalse(FindPassword(User, Kept));
  KeepPassword(User, 'first');
  KeepPassword(User, 'sécond');
  AssertTrue(FindPassword(User, Kept));
  AssertEquals('sécond', Kept);
  ForgetPassword(User);
  AssertFalse(FindPassword(User, Kept));
end;

initialization
  RegisterTest(TToolTest);
end.
