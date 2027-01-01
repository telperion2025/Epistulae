program RunTests;

{$mode objfpc}{$H+}

uses
{$ifdef unix}
  cthreads, cwstring,
{$endif}
  Classes, consoletestrunner, TestMessage, TestImap, TestTool;

var
  Runner: TTestRunner;
begin
  DefaultRunAllTests := True;
  DefaultFormat := fPlain;
  Runner := TTestRunner.Create(nil);
  Runner.Initialize;
  Runner.Run;
  Runner.Free;
end.
