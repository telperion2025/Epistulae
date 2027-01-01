{ Copyright (c) 2026 Andrew Christison. MIT licence, see LICENSE. }
{ Reading mail messages: header fields, and the text a person wants to see. }
unit EpiMessage;

{$mode objfpc}{$H+}

interface

uses
  Classes, SysUtils;

type
  TAttachment = record
    Name: string;
    MediaType: string;
    Size: Integer;
  end;
  TAttachments = array of TAttachment;

  { A message, or one part of it. Header values come back in UTF-8. }
  TMailPart = class
  private
    FHeader: TStringList;   { 'name=value', still encoded, in order }
    FBody: RawByteString;   { still encoded }
    FParts: TFPList;
    function GetPart(Index: Integer): TMailPart;
    procedure Split(Depth: Integer);
  public
    { Depth counts the messages this one is inside of. }
    constructor Create(const Source: RawByteString; Depth: Integer = 0);
    destructor Destroy; override;
    function RawField(const Name: string): RawByteString;
    { A header field as people read it; empty if absent. }
    function Field(const Name: string): string;
    { Such as 'text/plain'. }
    function MediaType: string;
    { A parameter such as 'charset' of a field such as 'Content-Type'. }
    function Parameter(const FieldName, Name: string): string;
    function FileName: string;
    function IsAttachment: Boolean;
    { The content with its transfer encoding undone. }
    function Content: RawByteString;
    { The text to show: the plain version if there is one, else the HTML
      version with its markup taken out. }
    function ReadableText: string;
    function Attachments: TAttachments;
    function PartCount: Integer;
    property Parts[Index: Integer]: TMailPart read GetPart;
  end;

{ Undoes =?charset?B?...?= in a header field (RFC 2047). }
function DecodeWords(const S: RawByteString): string;
function DecodeQuotedPrintable(const S: RawByteString; Underscores: Boolean = False): RawByteString;
function DecodeBase64(const S: RawByteString): RawByteString;
{ Text in the named character set, as UTF-8. Never fails: what cannot be read
  is replaced. }
function ToUtf8(const S: RawByteString; const Charset: string): string;
function HtmlToText(const Html: string): string;
{ Just the name in 'Name <address>', or the address if there is no name. }
function Correspondent(const Address: string): string;
{ Text from a stranger can hold codes that control the terminal. This takes
  them out, and the marks that reverse the direction of writing. }
function Harmless(const S: string; KeepLines: Boolean = True): string;

implementation

uses
{$ifdef unix}
  cwstring,  { conversions between character sets }
{$endif}
  StrUtils;

const
  MaxDepth = 30;
  White = [' ', #9, #10, #13];

{ Character sets }

function CodePageOf(const Charset: string): Word;
type
  TKnown = record
    Name: string;
    Page: Word;
  end;
const
  Known: array[0..17] of TKnown = (
    (Name: 'iso-8859-1'; Page: 1252),   { in mail, Windows-1252 is often called this }
    (Name: 'latin1'; Page: 1252),
    (Name: 'iso-8859-9'; Page: 1254),
    (Name: 'iso-8859-15'; Page: 28605),
    (Name: 'koi8-r'; Page: 20866),
    (Name: 'koi8-u'; Page: 21866),
    (Name: 'shift_jis'; Page: 932),
    (Name: 'shift-jis'; Page: 932),
    (Name: 'iso-2022-jp'; Page: 50220),
    (Name: 'euc-jp'; Page: 51932),
    (Name: 'gb2312'; Page: 936),
    (Name: 'gbk'; Page: 936),
    (Name: 'gb18030'; Page: 54936),
    (Name: 'big5'; Page: 950),
    (Name: 'euc-kr'; Page: 51949),
    (Name: 'ks_c_5601-1987'; Page: 949),
    (Name: 'macintosh'; Page: 10000),
    (Name: 'x-mac-roman'; Page: 10000));
var
  Entry: TKnown;
  Name: string;
  Number: Integer;
begin
  Name := LowerCase(Trim(Charset));
  for Entry in Known do
    if Entry.Name = Name then
      Exit(Entry.Page);
  if (Pos('windows-', Name) = 1) and TryStrToInt(Copy(Name, 9, 9), Number) then
    Exit(Number);
  if (Pos('iso-8859-', Name) = 1) and TryStrToInt(Copy(Name, 10, 9), Number) then
    Exit(28590 + Number);
  Result := CP_UTF8;  { also for us-ascii and for names nobody knows }
end;

{ Keeps valid UTF-8 and replaces every byte that is not part of it. }
function MendUtf8(const S: RawByteString): string;
const
  Replacement = #$EF#$BF#$BD;
var
  I, J, Extra: Integer;
  Code: LongWord;
  Good: Boolean;
  Pieces: TStringBuilder;
begin
  Pieces := TStringBuilder.Create;
  try
    I := 1;
    while I <= Length(S) do
    begin
      case Ord(S[I]) of
        $00..$7F: begin Extra := 0; Code := Ord(S[I]); end;
        $C2..$DF: begin Extra := 1; Code := Ord(S[I]) and $1F; end;
        $E0..$EF: begin Extra := 2; Code := Ord(S[I]) and $0F; end;
        $F0..$F4: begin Extra := 3; Code := Ord(S[I]) and $07; end;
      else
        Extra := 0;
        Code := $FFFFFFFF;
      end;
      Good := (Code <> $FFFFFFFF) and (I + Extra <= Length(S));
      if Good then
        for J := 1 to Extra do
        begin
          Good := Good and (Ord(S[I + J]) and $C0 = $80);
          Code := (Code shl 6) or (Ord(S[I + J]) and $3F);
        end;
      if Good and (((Extra = 2) and (Code < $800)) or ((Extra = 3) and (Code < $10000))
        or ((Code >= $D800) and (Code <= $DFFF)) or (Code > $10FFFF)) then
        Good := False;
      if Good then
      begin
        for J := 0 to Extra do
          Pieces.Append(S[I + J]);
        Inc(I, Extra + 1);
      end
      else
      begin
        Pieces.Append(Replacement);
        Inc(I);
      end;
    end;
    Result := Pieces.ToString;
  finally
    Pieces.Free;
  end;
end;

function ToUtf8(const S: RawByteString; const Charset: string): string;
var
  Page: Word;
  Copied: RawByteString;
begin
  Page := CodePageOf(Charset);
  Copied := S;
  UniqueString(Copied);
  if Page <> CP_UTF8 then
  begin
    SetCodePage(Copied, Page, False);
    SetCodePage(Copied, CP_UTF8, True);
  end;
  Result := MendUtf8(Copied);
  SetCodePage(RawByteString(Result), CP_UTF8, False);
end;

{ Transfer encodings }

function DecodeBase64(const S: RawByteString): RawByteString;
const
  Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
var
  Values: array[Char] of ShortInt;
  C: Char;
  I, Bits, Len: Integer;
  Value: LongWord;
begin
  for C := Low(Char) to High(Char) do
    Values[C] := -1;
  for I := 1 to 64 do
    Values[Alphabet[I]] := I - 1;
  Result := '';
  SetLength(Result, Length(S) div 4 * 3 + 3);
  Len := 0;
  Bits := 0;
  Value := 0;
  for C in S do
  begin
    { line ends, '=' and stray characters are skipped }
    if Values[C] < 0 then
      Continue;
    Value := ((Value shl 6) or LongWord(Values[C])) and $FFFFFF;
    Inc(Bits, 6);
    if Bits >= 8 then
    begin
      Dec(Bits, 8);
      Inc(Len);
      Result[Len] := Chr((Value shr Bits) and $FF);
    end;
  end;
  SetLength(Result, Len);
end;

function DecodeQuotedPrintable(const S: RawByteString; Underscores: Boolean): RawByteString;
var
  I, J, Len, Value: Integer;
begin
  Result := '';
  SetLength(Result, Length(S));
  Len := 0;
  I := 1;
  while I <= Length(S) do
  begin
    Inc(Len);
    Result[Len] := S[I];
    if Underscores and (S[I] = '_') then
      Result[Len] := ' '
    else if S[I] = '=' then
    begin
      if (I + 2 <= Length(S)) and TryStrToInt('$' + S[I + 1] + S[I + 2], Value) then
      begin
        Result[Len] := Chr(Value);
        Inc(I, 2);
      end
      else
      begin
        { '=' at the end of a line joins it to the next }
        J := I + 1;
        while (J <= Length(S)) and (S[J] in [' ', #9, #13]) do
          Inc(J);
        if (J > Length(S)) or (S[J] = #10) then
        begin
          Dec(Len);
          I := J;
        end;
      end;
    end;
    Inc(I);
  end;
  SetLength(Result, Len);
end;

function DecodeWords(const S: RawByteString): string;
var
  I, Start, Mark1, Mark2, Finish, Star: Integer;
  Charset, Kind, Text, Plain: string;
  Bytes, Pending: RawByteString;
  PendingCharset: string;
  AfterWord: Boolean;

  { A character may be split between two encoded words, so neighbours in the
    same character set are joined before they are converted. }
  procedure Flush;
  begin
    if Pending <> '' then
      Result := Result + ToUtf8(Pending, PendingCharset);
    Pending := '';
  end;

begin
  Result := '';
  Pending := '';
  PendingCharset := '';
  AfterWord := False;
  I := 1;
  while I <= Length(S) do
  begin
    Start := PosEx('=?', S, I);
    Finish := 0;
    Mark1 := 0;
    Mark2 := 0;
    if Start > 0 then
      Mark1 := PosEx('?', S, Start + 2);
    if Mark1 > 0 then
      Mark2 := PosEx('?', S, Mark1 + 1);
    if Mark2 > 0 then
      Finish := PosEx('?=', S, Mark2 + 1);
    if Finish = 0 then
    begin
      Flush;
      Result := Result + ToUtf8(Copy(S, I, MaxInt), 'utf-8');
      Exit;
    end;
    Plain := Copy(S, I, Start - I);
    Charset := Copy(S, Start + 2, Mark1 - Start - 2);
    Kind := UpperCase(Copy(S, Mark1 + 1, Mark2 - Mark1 - 1));
    Text := Copy(S, Mark2 + 1, Finish - Mark2 - 1);
    if ((Kind <> 'B') and (Kind <> 'Q')) or (Pos(' ', Charset) > 0) then
    begin
      Flush;
      Result := Result + ToUtf8(Copy(S, I, Start + 2 - I), 'utf-8');
      AfterWord := False;
      I := Start + 2;
      Continue;
    end;
    { a language may follow the character set: 'utf-8*en' }
    Star := Pos('*', Charset);
    if Star > 0 then
      SetLength(Charset, Star - 1);
    { white space between two encoded words does not count }
    if not (AfterWord and (Trim(Plain) = '')) then
    begin
      Flush;
      Result := Result + ToUtf8(Plain, 'utf-8');
    end;
    if not SameText(Charset, PendingCharset) then
      Flush;
    if Kind = 'B' then
      Bytes := DecodeBase64(Text)
    else
      Bytes := DecodeQuotedPrintable(Text, True);
    Pending := Pending + Bytes;
    PendingCharset := Charset;
    AfterWord := True;
    I := Finish + 2;
  end;
  Flush;
end;

{ Text }

function Harmless(const S: string; KeepLines: Boolean): string;
var
  I: Integer;
  Pieces: TStringBuilder;
begin
  Pieces := TStringBuilder.Create;
  try
    I := 1;
    while I <= Length(S) do
    begin
      { the control codes U+0080 to U+009F }
      if (S[I] = #$C2) and (I < Length(S)) and (S[I + 1] in [#$80..#$9F]) then
        Inc(I)
      { U+200E, U+200F, U+202A to U+202E and U+2066 to U+2069 }
      else if (S[I] = #$E2) and (I + 2 <= Length(S)) and
        (((S[I + 1] = #$80) and (S[I + 2] in [#$8E, #$8F, #$AA..#$AE])) or
         ((S[I + 1] = #$81) and (S[I + 2] in [#$A6..#$A9]))) then
        Inc(I, 2)
      else if S[I] in [#9, #10] then
      begin
        if KeepLines then
          Pieces.Append(S[I])
        else
          Pieces.Append(' ');
      end
      else if (S[I] >= ' ') and (S[I] <> #127) then
        Pieces.Append(S[I]);
      Inc(I);
    end;
    Result := Pieces.ToString;
  finally
    Pieces.Free;
  end;
end;

function Correspondent(const Address: string): string;
var
  Open: Integer;
begin
  Result := Trim(Address);
  Open := Pos('<', Result);
  if Open > 1 then
    Result := Trim(Copy(Result, 1, Open - 1))
  else if Open = 1 then
    Result := Copy(Result, 2, Pos('>', Result + '>') - 2);
  if (Length(Result) >= 2) and (Result[1] = '"') and (Result[Length(Result)] = '"') then
    Result := StringReplace(Copy(Result, 2, Length(Result) - 2), '\"', '"', [rfReplaceAll]);
end;

function HtmlToText(const Html: string): string;
var
  Lower, Tag, Name: string;
  I, J: Integer;
  Pieces: TStringBuilder;
  Gap: Boolean;
  Breaks: Integer;   { line ends at the end of Pieces }

  procedure LineEnds(Count: Integer);
  begin
    while (Breaks < Count) and (Pieces.Length > 0) do
    begin
      Pieces.Append(#10);
      Inc(Breaks);
    end;
    Gap := False;
  end;

  procedure Put(const S: string);
  begin
    if S = '' then
      Exit;
    if Gap and (Breaks = 0) and (Pieces.Length > 0) then
      Pieces.Append(' ');
    Gap := False;
    Pieces.Append(S);
    Breaks := 0;
  end;

  { I stands on '&'; moves past the whole of it. }
  function Entity: string;
  const
    Names: array[0..17] of array[0..1] of string = (
      ('amp', '&'), ('lt', '<'), ('gt', '>'), ('quot', '"'), ('apos', ''''), ('nbsp', ' '),
      ('ndash', '–'), ('mdash', '—'), ('lsquo', '‘'), ('rsquo', '’'), ('ldquo', '“'),
      ('rdquo', '”'), ('hellip', '…'), ('euro', '€'), ('pound', '£'), ('copy', '©'),
      ('bull', '•'), ('zwnj', ''));
  var
    Finish, Code, N: Integer;
    Word: string;
    Known: Boolean;
  begin
    Finish := PosEx(';', Html, I);
    if (Finish > 0) and (Finish - I <= 10) then
    begin
      Word := Copy(Html, I + 1, Finish - I - 1);
      for N := Low(Names) to High(Names) do
        if Names[N][0] = Word then
        begin
          I := Finish + 1;
          Exit(Names[N][1]);
        end;
      Known := False;
      Code := 0;
      if (Length(Word) > 2) and (Word[1] = '#') and (Word[2] in ['x', 'X']) then
        Known := TryStrToInt('$' + Copy(Word, 3, 9), Code)
      else if (Length(Word) > 1) and (Word[1] = '#') then
        Known := TryStrToInt(Copy(Word, 2, 9), Code);
      if Known and (Code > 0) and (Code <= $10FFFF) and ((Code < $D800) or (Code > $DFFF)) then
      begin
        I := Finish + 1;
        if Code = $A0 then
          Exit(' ');
        if Code < $10000 then
          Exit(UTF8Encode(UnicodeString(WideChar(Code))));
        Dec(Code, $10000);
        Exit(UTF8Encode(UnicodeString(WideChar($D800 + Code shr 10))
          + UnicodeString(WideChar($DC00 + Code and $3FF))));
      end;
    end;
    Inc(I);
    Result := '&';
  end;

begin
  Lower := LowerCase(Html);
  Pieces := TStringBuilder.Create;
  try
    Gap := False;
    Breaks := 0;
    I := 1;
    while I <= Length(Html) do
      case Html[I] of
        '<':
          begin
            if Copy(Html, I, 4) = '<!--' then
            begin
              J := PosEx('-->', Html, I + 4);
              if J = 0 then
                Break;
              I := J + 3;
              Continue;
            end;
            J := PosEx('>', Html, I);
            if J = 0 then
              Break;
            Tag := Copy(Lower, I + 1, J - I - 1);
            I := J + 1;
            Name := ExtractWord(1, Tag, White + ['/']);
            if (Pos('/', Tag) <> 1) and
              ((Name = 'style') or (Name = 'script') or (Name = 'head') or (Name = 'title')) then
            begin
              J := PosEx('</' + Name, Lower, I);
              if J = 0 then
                Break;
              I := J;
            end
            else if Name = 'br' then
            begin
              if Pieces.Length > 0 then
              begin
                Pieces.Append(#10);
                Inc(Breaks);
              end;
              Gap := False;
            end
            else if (Name = 'p') or (Name = 'table') or (Name = 'ul') or (Name = 'ol')
              or (Name = 'blockquote') or ((Length(Name) = 2) and (Name[1] = 'h') and (Name[2] in ['1'..'6'])) then
              LineEnds(2)
            else if (Name = 'div') or (Name = 'tr') or (Name = 'hr') then
              LineEnds(1)
            else if (Name = 'li') and (Pos('/', Tag) <> 1) then
            begin
              LineEnds(1);
              Put('- ');
            end
            else if (Name = 'td') or (Name = 'th') then
              Gap := True;
          end;
        '&': Put(Entity);
        ' ', #9, #10, #13:
          begin
            Gap := True;
            Inc(I);
          end;
      else
        J := I;
        while (J <= Length(Html)) and not (Html[J] in ['<', '&', ' ', #9, #10, #13]) do
          Inc(J);
        Put(Copy(Html, I, J - I));
        I := J;
      end;
    Result := Trim(Pieces.ToString);
  finally
    Pieces.Free;
  end;
end;

{ TMailPart }

constructor TMailPart.Create(const Source: RawByteString; Depth: Integer);
var
  At, Eol, Colon: Integer;
  Line, Name, Value: RawByteString;

  procedure Keep;
  begin
    if Name <> '' then
      FHeader.Add(Name + '=' + Value);
    Name := '';
  end;

begin
  inherited Create;
  FHeader := TStringList.Create;
  FParts := TFPList.Create;
  Name := '';
  Value := '';
  At := 1;
  while At <= Length(Source) do
  begin
    Eol := PosEx(#10, Source, At);
    if Eol = 0 then
      Eol := Length(Source) + 1;
    Line := Copy(Source, At, Eol - At);
    At := Eol + 1;
    if (Line <> '') and (Line[Length(Line)] = #13) then
      SetLength(Line, Length(Line) - 1);
    if Line = '' then
      Break;  { the body follows }
    if Line[1] in [' ', #9] then
    begin
      { a long field goes on }
      Value := Value + ' ' + Trim(Line);
      Continue;
    end;
    Keep;
    Colon := Pos(':', Line);
    if Colon > 1 then
    begin
      Name := LowerCase(Trim(Copy(Line, 1, Colon - 1)));
      Value := Trim(Copy(Line, Colon + 1, MaxInt));
    end;
  end;
  Keep;
  FBody := Copy(Source, At, MaxInt);
  Split(Depth);
end;

destructor TMailPart.Destroy;
var
  I: Integer;
begin
  if FParts <> nil then
    for I := 0 to FParts.Count - 1 do
      TObject(FParts[I]).Free;
  FParts.Free;
  FHeader.Free;
  inherited Destroy;
end;

procedure TMailPart.Split(Depth: Integer);
var
  Mark, Line: RawByteString;
  At, Eol, Start, Finish: Integer;
  Last: Boolean;
begin
  if (Pos('multipart/', MediaType) <> 1) or (Depth >= MaxDepth) then
    Exit;
  Mark := Parameter('Content-Type', 'boundary');
  if Mark = '' then
    Exit;
  Mark := '--' + Mark;
  Start := 0;
  At := 1;
  Last := False;
  while (At <= Length(FBody)) and not Last do
  begin
    Eol := PosEx(#10, FBody, At);
    if Eol = 0 then
      Eol := Length(FBody) + 1;
    { only lines that begin like a boundary are worth copying }
    if CompareByte(FBody[At], Mark[1], 2) = 0 then
    begin
      Line := TrimRight(Copy(FBody, At, Eol - At));
      Last := Line = Mark + '--';
      if Last or (Line = Mark) then
      begin
        { the line end before a boundary belongs to the boundary }
        Finish := At - 1;
        if (Finish >= 1) and (FBody[Finish] = #10) then
          Dec(Finish);
        if (Finish >= 1) and (FBody[Finish] = #13) then
          Dec(Finish);
        if Start > 0 then
          FParts.Add(TMailPart.Create(Copy(FBody, Start, Finish - Start + 1), Depth + 1));
        Start := Eol + 1;
      end;
    end;
    At := Eol + 1;
  end;
  if (Start > 0) and not Last then  { cut short on its way }
    FParts.Add(TMailPart.Create(Copy(FBody, Start, MaxInt), Depth + 1));
end;

function TMailPart.GetPart(Index: Integer): TMailPart;
begin
  Result := TMailPart(FParts[Index]);
end;

function TMailPart.PartCount: Integer;
begin
  Result := FParts.Count;
end;

function TMailPart.RawField(const Name: string): RawByteString;
var
  I: Integer;
begin
  Result := '';
  I := FHeader.IndexOfName(LowerCase(Name));
  if I >= 0 then
    Result := Copy(FHeader[I], Length(Name) + 2, MaxInt);
end;

function TMailPart.Field(const Name: string): string;
begin
  Result := DecodeWords(RawField(Name));
end;

function TMailPart.MediaType: string;
begin
  Result := LowerCase(Trim(ExtractDelimited(1, RawField('Content-Type'), [';'])));
  if Pos('/', Result) = 0 then
    Result := 'text/plain';
end;

{ Parameters come as name=value, name="value", and for other alphabets as
  name*=utf-8''value or in pieces as name*0=, name*1= (RFC 2231). }
function TMailPart.Parameter(const FieldName, Name: string): string;
var
  Source, Key, Value, Joined, Charset: RawByteString;
  I, Next, Mark: Integer;
  Coded, AnyCoded, Found: Boolean;

  procedure ReadOne;
  var
    Start: Integer;
  begin
    Start := I;
    while (I <= Length(Source)) and not (Source[I] in ['=', ';']) do
      Inc(I);
    Key := LowerCase(Trim(Copy(Source, Start, I - Start)));
    Value := '';
    if (I > Length(Source)) or (Source[I] = ';') then
      Exit;
    Inc(I);
    while (I <= Length(Source)) and (Source[I] in White) do
      Inc(I);
    if (I <= Length(Source)) and (Source[I] = '"') then
    begin
      Inc(I);
      while (I <= Length(Source)) and (Source[I] <> '"') do
      begin
        if (Source[I] = '\') and (I < Length(Source)) then
          Inc(I);
        Value := Value + Source[I];
        Inc(I);
      end;
      while (I <= Length(Source)) and (Source[I] <> ';') do
        Inc(I);
    end
    else
    begin
      Start := I;
      while (I <= Length(Source)) and (Source[I] <> ';') do
        Inc(I);
      Value := Trim(Copy(Source, Start, I - Start));
    end;
  end;

  function Unescape(const S: RawByteString): RawByteString;
  var
    N, Code: Integer;
  begin
    Result := '';
    N := 1;
    while N <= Length(S) do
    begin
      if (S[N] = '%') and (N + 2 <= Length(S)) and TryStrToInt('$' + S[N + 1] + S[N + 2], Code) then
      begin
        Result := Result + Chr(Code);
        Inc(N, 2);
      end
      else
        Result := Result + S[N];
      Inc(N);
    end;
  end;

begin
  Source := RawField(FieldName);
  Joined := '';
  Charset := 'utf-8';
  Next := 0;
  AnyCoded := False;
  Found := False;
  I := Pos(';', Source);
  if I = 0 then
    Exit('');
  while I < Length(Source) do
  begin
    Inc(I);
    ReadOne;
    if (Key = Name) and not Found then
    begin
      Joined := Value;
      Found := True;
      Continue;
    end;
    Coded := (Key <> '') and (Key[Length(Key)] = '*');
    if Coded then
      SetLength(Key, Length(Key) - 1);
    if (Key = Name + '*' + IntToStr(Next)) or (Coded and (Key = Name)) then
    begin
      if Next = 0 then
      begin
        Joined := '';
        Found := True;
        if Coded then
        begin
          { charset'language'value }
          Mark := PosEx('''', Value, Pos('''', Value) + 1);
          if (Pos('''', Value) > 0) and (Mark > 0) then
          begin
            Charset := Copy(Value, 1, Pos('''', Value) - 1);
            Value := Copy(Value, Mark + 1, MaxInt);
          end;
        end;
      end;
      if Coded then
        Value := Unescape(Value);
      AnyCoded := AnyCoded or Coded;
      Joined := Joined + Value;
      Inc(Next);
    end;
  end;
  if AnyCoded then
    Result := ToUtf8(Joined, Charset)
  else
    Result := DecodeWords(Joined);
end;

function TMailPart.FileName: string;
begin
  Result := Parameter('Content-Disposition', 'filename');
  if Result = '' then
    Result := Parameter('Content-Type', 'name');
end;

function TMailPart.IsAttachment: Boolean;
begin
  Result := (Pos('attachment', LowerCase(RawField('Content-Disposition'))) = 1)
    or (FileName <> '')
    or ((PartCount = 0) and (Pos('text/', MediaType) <> 1) and (Pos('multipart/', MediaType) <> 1));
end;

function TMailPart.Content: RawByteString;
var
  Encoding: string;
begin
  Encoding := LowerCase(Trim(RawField('Content-Transfer-Encoding')));
  if Encoding = 'base64' then
    Result := DecodeBase64(FBody)
  else if Encoding = 'quoted-printable' then
    Result := DecodeQuotedPrintable(FBody)
  else
    Result := FBody;
end;

function TMailPart.ReadableText: string;
var
  I: Integer;
  Part, Plain: TMailPart;
  Text: string;
begin
  Result := '';
  if PartCount = 0 then
  begin
    if (Pos('text/', MediaType) <> 1) or IsAttachment then
      Exit;
    Result := ToUtf8(Content, Parameter('Content-Type', 'charset'));
    Result := StringReplace(Result, #13#10, #10, [rfReplaceAll]);
    if MediaType = 'text/html' then
      Result := HtmlToText(Result);
    Exit;
  end;
  if MediaType = 'multipart/alternative' then
  begin
    Plain := nil;
    for I := 0 to PartCount - 1 do
      if (Plain = nil) and (Parts[I].MediaType = 'text/plain') then
        Plain := Parts[I];
    if Plain <> nil then
      Result := Plain.ReadableText;
    { some senders leave the plain version empty }
    if Trim(Result) <> '' then
      Exit;
    for I := PartCount - 1 downto 0 do
    begin
      Result := Parts[I].ReadableText;
      if Trim(Result) <> '' then
        Exit;
    end;
    Exit;
  end;
  for I := 0 to PartCount - 1 do
  begin
    Part := Parts[I];
    Text := Part.ReadableText;
    if (Result <> '') and (Text <> '') then
      Result := TrimRight(Result) + #10#10;
    Result := Result + Text;
  end;
end;

function TMailPart.Attachments: TAttachments;
var
  Found: TAttachments;

  procedure Collect(Part: TMailPart);
  var
    I: Integer;
    One: TAttachment;
  begin
    if Part.PartCount > 0 then
    begin
      for I := 0 to Part.PartCount - 1 do
        Collect(Part.Parts[I]);
      Exit;
    end;
    if not Part.IsAttachment then
      Exit;
    One.Name := Part.FileName;
    if One.Name = '' then
      One.Name := 'unnamed';
    One.MediaType := Part.MediaType;
    One.Size := Length(Part.Content);
    SetLength(Found, Length(Found) + 1);
    Found[High(Found)] := One;
  end;

begin
  Found := nil;
  Collect(Self);
  Result := Found;
end;

initialization
  { strings are UTF-8 throughout, whatever the language settings say }
  SetMultiByteConversionCodePage(CP_UTF8);
end.
