{ Copyright (c) 2026 Andrew Christison. MIT licence, see LICENSE. }
unit TestMessage;

{$mode objfpc}{$H+}

interface

uses
  fpcunit, testregistry, SysUtils, EpiMessage;

type
  TMessageTest = class(TTestCase)
  private
    function Text(const Source: RawByteString): string;
  published
    procedure HeaderWords;
    procedure BrokenHeaderWords;
    procedure FoldedHeader;
    procedure CharacterSets;
    procedure BrokenUtf8;
    procedure QuotedPrintable;
    procedure Base64;
    procedure PlainBeforeHtml;
    procedure HtmlWhenPlainIsEmpty;
    procedure Html;
    procedure HtmlHidesScripts;
    procedure AttachmentNames;
    procedure TextFileIsNotBody;
    procedure CutShort;
    procedure DeepNesting;
    procedure NoHeader;
    procedure Names;
    procedure HarmlessText;
  end;

implementation

const
  CRLF = #13#10;

function TMessageTest.Text(const Source: RawByteString): string;
var
  Part: TMailPart;
begin
  Part := TMailPart.Create(Source);
  try
    Result := Part.ReadableText;
  finally
    Part.Free;
  end;
end;

procedure TMessageTest.HeaderWords;
begin
  AssertEquals('Zoë Smith <z@x.org>', DecodeWords('=?utf-8?Q?Zo=C3=AB_Smith?= <z@x.org>'));
  AssertEquals('spaces between words vanish', 'ab', DecodeWords('=?utf-8?Q?a?=  =?utf-8?Q?b?='));
  AssertEquals('spaces around text stay', 'a and b', DecodeWords('=?utf-8?Q?a?= and =?utf-8?Q?b?='));
  AssertEquals('a character in two halves', 'é!', DecodeWords('=?utf-8?Q?=C3?= =?utf-8?Q?=A9!?='));
  AssertEquals('mixed sets', 'éé', DecodeWords('=?iso-8859-1?Q?=E9?= =?utf-8*fr?B?w6k=?='));
end;

procedure TMessageTest.BrokenHeaderWords;
begin
  AssertEquals('=?utf-8?Q?abc', DecodeWords('=?utf-8?Q?abc'));
  AssertEquals('=?utf-8?X?abc?= d', DecodeWords('=?utf-8?X?abc?= d'));
  AssertEquals('is 2+2=?', DecodeWords('is 2+2=?'));
  AssertEquals('', DecodeWords(''));
end;

procedure TMessageTest.FoldedHeader;
var
  Part: TMailPart;
begin
  Part := TMailPart.Create('SUBJECT: one' + CRLF + #9'two' + CRLF + 'X: y=z' + CRLF + CRLF + 'body');
  try
    AssertEquals('one two', Part.Field('Subject'));
    AssertEquals('y=z', Part.Field('X'));
    AssertEquals('', Part.Field('Absent'));
  finally
    Part.Free;
  end;
end;

procedure TMessageTest.CharacterSets;
begin
  AssertEquals('€ “é”', ToUtf8(#$80' '#$93#$E9#$94, 'windows-1252'));
  AssertEquals('“é”', ToUtf8(#$93#$E9#$94, 'ISO-8859-1'));
  AssertEquals('€', ToUtf8(#$A4, 'iso-8859-15'));
  AssertEquals('Привет', ToUtf8(#$F0#$D2#$C9#$D7#$C5#$D4, 'koi8-r'));
  AssertEquals('日本', ToUtf8(#$93#$FA#$96#$7B, 'Shift_JIS'));
  AssertEquals('中文', ToUtf8(#$D6#$D0#$CE#$C4, 'gb2312'));
  AssertEquals('unknown sets are read as UTF-8', 'é', ToUtf8('é', 'no-such-set'));
end;

procedure TMessageTest.BrokenUtf8;
begin
  AssertEquals('a'#$EF#$BF#$BD'b', ToUtf8('a'#$FF'b', 'utf-8'));
  AssertEquals('cut short', 'a'#$EF#$BF#$BD, ToUtf8('a'#$C3, 'utf-8'));
  AssertEquals('overlong', #$EF#$BF#$BD#$EF#$BF#$BD, ToUtf8(#$C0#$AF, 'utf-8'));
end;

procedure TMessageTest.QuotedPrintable;
begin
  AssertEquals('ab c=d', DecodeQuotedPrintable('a=' + CRLF + 'b=20c=3Dd'));
  AssertEquals('soft end with spaces', 'ab', DecodeQuotedPrintable('a=  ' + CRLF + 'b'));
  AssertEquals('not a code', 'a=zz', DecodeQuotedPrintable('a=zz'));
  AssertEquals('a', DecodeQuotedPrintable('a='));
end;

procedure TMessageTest.Base64;
begin
  AssertEquals('Hello', DecodeBase64('SGVs' + CRLF + 'bG8='));
  AssertEquals('', DecodeBase64(''));
  AssertEquals('no padding', 'Hell', DecodeBase64('SGVsbA'));
end;

const
  Both = 'Content-Type: multipart/alternative; boundary=x' + CRLF + CRLF + 'preamble' + CRLF +
    '--x' + CRLF + 'Content-Type: text/plain' + CRLF + CRLF + '%s' + CRLF +
    '--x' + CRLF + 'Content-Type: text/html' + CRLF + CRLF + '<p>rich</p>' + CRLF + '--x--' + CRLF + 'epilogue';

procedure TMessageTest.PlainBeforeHtml;
begin
  AssertEquals('plain', Text(Format(Both, ['plain'])));
end;

procedure TMessageTest.HtmlWhenPlainIsEmpty;
begin
  AssertEquals('rich', Text(Format(Both, [' '])));
end;

procedure TMessageTest.Html;
begin
  AssertEquals('Dear Zoë,'#10#10'Tom & I'#10'agree: 1 < 2.'#10#10'- one'#10'- two',
    HtmlToText('<html><body><p>Dear  Zo&#235;,</p>'#10'<p>Tom &amp; I<br>agree: 1 &lt; 2.</p>' +
      '<ul><li>one</li><li>two</li></ul></body></html>'));
  AssertEquals('bold joins', 'a bold word', HtmlToText('a <b>bold</b> word'));
  AssertEquals('emoji', '😀', HtmlToText('&#x1F600;'));
  AssertEquals('AT&T & co', HtmlToText('AT&T & co'));
  AssertEquals('open tag', 'a', HtmlToText('a<b'));
end;

procedure TMessageTest.HtmlHidesScripts;
begin
  AssertEquals('shown', HtmlToText('<HEAD><title>t</title></HEAD><STYLE>p{}</STYLE><!-- c > --><script>if (a<b) x()</script>shown'));
end;

procedure TMessageTest.AttachmentNames;

  function NameIn(const Disposition: string): string;
  var
    Part: TMailPart;
  begin
    Part := TMailPart.Create('Content-Type: application/pdf' + CRLF +
      'Content-Disposition: ' + Disposition + CRLF + CRLF + 'x');
    try
      AssertEquals(1, Length(Part.Attachments));
      Result := Part.Attachments[0].Name;
    finally
      Part.Free;
    end;
  end;

begin
  AssertEquals('a;b.pdf', NameIn('attachment; filename="a;b.pdf"'));
  AssertEquals('plain.pdf', NameIn('attachment; size=4; filename=plain.pdf'));
  AssertEquals('é.pdf', NameIn('attachment; filename*=utf-8''''%C3%A9.pdf'));
  AssertEquals('long name.pdf', NameIn('attachment; filename*0="long "; filename*1="name.pdf"'));
  AssertEquals('é.pdf', NameIn('attachment; filename="=?utf-8?Q?=C3=A9.pdf?="'));
  AssertEquals('unnamed', NameIn('attachment'));
end;

procedure TMessageTest.TextFileIsNotBody;
begin
  AssertEquals('', Text('Content-Type: text/plain' + CRLF + 'Content-Disposition: attachment; filename=a.txt'
    + CRLF + CRLF + 'notes'));
end;

procedure TMessageTest.CutShort;
begin
  AssertEquals('hel', Text('Content-Type: multipart/mixed; boundary=x' + CRLF + CRLF + '--x' + CRLF + CRLF + 'hel'));
  AssertEquals('no parts at all', '', Text('Content-Type: multipart/mixed; boundary=x' + CRLF + CRLF));
end;

procedure TMessageTest.DeepNesting;
var
  Source: string;
  I: Integer;
begin
  Source := '';
  for I := 1 to 5000 do
    Source := Source + 'Content-Type: multipart/mixed; boundary=b' + IntToStr(I) + CRLF + CRLF +
      '--b' + IntToStr(I) + CRLF;
  Text(Source);  { must neither fail nor take long }
end;

procedure TMessageTest.NoHeader;
begin
  AssertEquals('', Text(''));
  AssertEquals('only a body', Text(CRLF + 'only a body'));
end;

procedure TMessageTest.Names;
begin
  AssertEquals('Zoë', Correspondent('Zoë <z@x.org>'));
  AssertEquals('Smith, Zoë', Correspondent('"Smith, Zoë" <z@x.org>'));
  AssertEquals('z@x.org', Correspondent('<z@x.org>'));
  AssertEquals('z@x.org', Correspondent('z@x.org'));
end;

procedure TMessageTest.HarmlessText;
begin
  AssertEquals('[31mred', Harmless(#27'[31mred'));
  AssertEquals('control codes in UTF-8', 'ab', Harmless('a'#$C2#$9B'b'));
  AssertEquals('reversed names', 'gpj.exe', Harmless(#$E2#$80#$AE'gpj.exe'));
  AssertEquals('é €', Harmless('é €'));
  AssertEquals('a'#10'b', Harmless('a'#13#10'b'));
  AssertEquals('a b', Harmless('a'#10'b', False));
end;

initialization
  RegisterTest(TMessageTest);
end.
