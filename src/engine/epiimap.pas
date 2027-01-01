{ Copyright (c) 2026 Andrew Christison. MIT licence, see LICENSE. }
{ A client for IMAP, the protocol for reading mail on a server (RFC 3501).

  Mailboxes are opened with EXAMINE and messages fetched with PEEK, so looking
  at mail changes nothing on the server, not even the 'read' mark. }
unit EpiImap;

{$mode objfpc}{$H+}

interface

uses
  Classes, SysUtils, EpiConnection;

type
  EImap = class(Exception);
  { The server refused the name or password. }
  EImapLogin = class(EImap);

  TImapSecurity = (isTls, isStartTls);

  TImapNodeKind = (nkAtom, nkString, nkNil, nkList);

  { One value in a server's answer. A list owns its items. }
  TImapNode = class
  private
    FItems: TFPList;
    function GetItem(Index: Integer): TImapNode;
  public
    Kind: TImapNodeKind;
    Text: RawByteString;
    constructor Create(AKind: TImapNodeKind; const AText: RawByteString = '');
    destructor Destroy; override;
    function Count: Integer;
    { The value that follows a name, as in (UID 7 FLAGS ()); nil if absent. }
    function After(const Name: string): TImapNode;
    function Has(const Name: string): Boolean;
    property Items[Index: Integer]: TImapNode read GetItem; default;
  end;

  TImapTrace = procedure(const Line: string) of object;

  TImapFolder = record
    Name: string;           { for people, in UTF-8 }
    RawName: RawByteString; { as the server spells it }
    Selectable: Boolean;
    Use: string;            { 'Sent', 'Trash' and so on, or empty }
  end;
  TImapFolders = array of TImapFolder;

  TImapSummary = record
    Uid: LongWord;
    Seen: Boolean;
    Size: Int64;
    Header: RawByteString;
  end;
  TImapSummaries = array of TImapSummary;

  TImapClient = class
  private
    FConnection: TMailConnection;
    FTag: Integer;
    FMessages: LongWord;
    FOnTrace: TImapTrace;
    procedure Trace(const Line: string);
    function ReadAnswer: TImapNode;
    { Sends a command and returns the untagged answers. The caller frees them. }
    function Run(const Command: RawByteString; const Shown: string = ''): TFPList;
    procedure RunQuietly(const Command: RawByteString; const Shown: string = '');
    procedure SendLiterals(const Command: RawByteString);
  public
    constructor Create(const Host: string; Port: Word; Security: TImapSecurity;
      const PinnedCertificate: string = ''; AOnTrace: TImapTrace = nil);
    destructor Destroy; override;
    procedure Login(const User, Password: string);
    function Folders: TImapFolders;
    procedure Open(const RawName: RawByteString);
    { The newest Count messages of the open mailbox, oldest first. }
    function Newest(Count: Integer): TImapSummaries;
    { A whole message as it was sent. }
    function Message(Uid: LongWord): RawByteString;
    property Connection: TMailConnection read FConnection;
    { Messages in the open mailbox. }
    property Messages: LongWord read FMessages;
  end;

{ A string as IMAP wants it: quoted, or as a literal if it cannot be quoted. }
function ImapString(const S: RawByteString): RawByteString;
{ Mailbox names outside ASCII travel in a form of UTF-7 (RFC 3501, 5.1.3). }
function DecodeMailboxName(const S: RawByteString): string;
procedure FreeNodes(List: TFPList);

implementation

const
  { larger than either provider lets a message be }
  MaxLiteral = 200 * 1024 * 1024;
  MaxAnswer = 400 * 1024 * 1024;
  MaxDepth = 64;

procedure FreeNodes(List: TFPList);
var
  I: Integer;
begin
  if List = nil then
    Exit;
  for I := 0 to List.Count - 1 do
    TObject(List[I]).Free;
  List.Free;
end;

{ TImapNode }

constructor TImapNode.Create(AKind: TImapNodeKind; const AText: RawByteString);
begin
  inherited Create;
  Kind := AKind;
  Text := AText;
  if Kind = nkList then
    FItems := TFPList.Create;
end;

destructor TImapNode.Destroy;
begin
  FreeNodes(FItems);
  inherited Destroy;
end;

function TImapNode.GetItem(Index: Integer): TImapNode;
begin
  Result := TImapNode(FItems[Index]);
end;

function TImapNode.Count: Integer;
begin
  if FItems = nil then
    Result := 0
  else
    Result := FItems.Count;
end;

function TImapNode.After(const Name: string): TImapNode;
var
  I: Integer;
begin
  I := 0;
  while I < Count - 1 do
  begin
    if (Items[I].Kind = nkAtom) and SameText(Items[I].Text, Name) then
      Exit(Items[I + 1]);
    Inc(I, 2);
  end;
  Result := nil;
end;

function TImapNode.Has(const Name: string): Boolean;
var
  I: Integer;
begin
  for I := 0 to Count - 1 do
    if (Items[I].Kind = nkAtom) and SameText(Items[I].Text, Name) then
      Exit(True);
  Result := False;
end;

{ Helpers }

function ImapString(const S: RawByteString): RawByteString;
var
  C: Char;
begin
  Result := '"';
  for C in S do
  begin
    if C in [#0] then
      raise EImap.Create('A name or password cannot contain a zero byte.');
    if (C in [#10, #13]) or (C > #126) then
      Exit('{' + IntToStr(Length(S)) + '}' + #13#10 + S);
    if C in ['"', '\'] then
      Result := Result + '\';
    Result := Result + C;
  end;
  Result := Result + '"';
end;

function DecodeMailboxName(const S: RawByteString): string;
const
  Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+,';
var
  I, Bits, Value, Digit: Integer;
  Wide: UnicodeString;
begin
  Result := '';
  I := 1;
  while I <= Length(S) do
  begin
    if S[I] <> '&' then
    begin
      Result := Result + S[I];
      Inc(I);
      Continue;
    end;
    Inc(I);
    if (I <= Length(S)) and (S[I] = '-') then
    begin
      Result := Result + '&';
      Inc(I);
      Continue;
    end;
    Wide := '';
    Bits := 0;
    Value := 0;
    while (I <= Length(S)) and (S[I] <> '-') do
    begin
      Digit := Pos(S[I], Alphabet) - 1;
      if Digit < 0 then
        Exit(S);  { not in this form after all }
      Value := ((Value shl 6) or Digit) and $3FFFFF;
      Inc(Bits, 6);
      if Bits >= 16 then
      begin
        Dec(Bits, 16);
        Wide := Wide + WideChar((Value shr Bits) and $FFFF);
      end;
      Inc(I);
    end;
    Inc(I);
    Result := Result + UTF8Encode(Wide);
  end;
end;

{ TImapClient }

constructor TImapClient.Create(const Host: string; Port: Word; Security: TImapSecurity;
  const PinnedCertificate: string; AOnTrace: TImapTrace);
var
  Greeting, Answer: TImapNode;
  Answers: TFPList;
  CanSecure: Boolean;
  I: Integer;
begin
  inherited Create;
  FOnTrace := AOnTrace;
  FConnection := TMailConnection.Create(Host, Port);
  if Security = isTls then
    FConnection.StartTls(PinnedCertificate);
  Greeting := ReadAnswer;
  try
    if not Greeting.Has('OK') then
      raise EImap.CreateFmt('%s is not accepting mail connections now.', [Host]);
  finally
    Greeting.Free;
  end;
  if Security = isStartTls then
  begin
    CanSecure := False;
    Answers := Run('CAPABILITY');
    try
      for I := 0 to Answers.Count - 1 do
      begin
        Answer := TImapNode(Answers[I]);
        if Answer.Has('CAPABILITY') and Answer.Has('STARTTLS') then
          CanSecure := True;
      end;
    finally
      FreeNodes(Answers);
    end;
    if not CanSecure then
      raise EImap.CreateFmt('%s does not offer encryption (STARTTLS) on port %d.', [Host, Port]);
    RunQuietly('STARTTLS');
    FConnection.StartTls(PinnedCertificate);
  end;
end;

destructor TImapClient.Destroy;
begin
  FConnection.Free;
  inherited Destroy;
end;

procedure TImapClient.Trace(const Line: string);
begin
  if Assigned(FOnTrace) then
    FOnTrace(Line);
end;

{ One answer is a line, continued after each literal: a number in curly
  brackets, a line end, and then that many bytes of any kind. }
function TImapClient.ReadAnswer: TImapNode;
var
  Line: RawByteString;
  P: Integer;
  Total: Int64;

  procedure NextLine;
  begin
    Line := FConnection.ReadLine;
    Trace('< ' + Line);
    P := 1;
  end;

  function Bad(const What: string): EImap;
  begin
    Result := EImap.CreateFmt('%s sent an answer that makes no sense (%s).', [FConnection.Host, What]);
  end;

  function Literal: RawByteString;
  var
    Close: Integer;
    Size: Int64;
  begin
    Close := Pos('}', Line, P);
    if (Close <> Length(Line)) or not TryStrToInt64(Copy(Line, P + 1, Close - P - 1), Size)
      or (Size < 0) then
      raise Bad('literal');
    Inc(Total, Size);
    if (Size > MaxLiteral) or (Total > MaxAnswer) then
      raise EImap.CreateFmt('%s sent a message that is too large.', [FConnection.Host]);
    Result := FConnection.ReadBytes(Size);
    Trace(Format('< (%d bytes)', [Size]));
    NextLine;
  end;

  function Quoted: RawByteString;
  var
    Len: Integer;
  begin
    Result := '';
    SetLength(Result, Length(Line) - P);
    Len := 0;
    Inc(P);
    while (P <= Length(Line)) and (Line[P] <> '"') do
    begin
      if (Line[P] = '\') and (P < Length(Line)) then
        Inc(P);
      Inc(Len);
      Result[Len] := Line[P];
      Inc(P);
    end;
    if P > Length(Line) then
      raise Bad('open quote');
    Inc(P);
    SetLength(Result, Len);
  end;

  { Names such as BODY[HEADER.FIELDS (FROM TO)] hold spaces and brackets. }
  function Atom: RawByteString;
  var
    Start, Brackets: Integer;
  begin
    Start := P;
    Brackets := 0;
    while P <= Length(Line) do
    begin
      if Line[P] = '[' then
        Inc(Brackets)
      else if (Line[P] = ']') and (Brackets > 0) then
        Dec(Brackets)
      else if (Brackets = 0) and (Line[P] in [' ', '(', ')', '"']) then
        Break;
      Inc(P);
    end;
    if P = Start then
      raise Bad('empty value');
    Result := Copy(Line, Start, P - Start);
  end;

  procedure ReadItems(List: TImapNode; Depth: Integer);
  var
    Item: TImapNode;
    Word: RawByteString;
  begin
    if Depth > MaxDepth then
      raise Bad('nesting');
    while True do
    begin
      while (P <= Length(Line)) and (Line[P] = ' ') do
        Inc(P);
      if P > Length(Line) then
      begin
        if Depth > 0 then
          raise Bad('open bracket');
        Exit;
      end;
      case Line[P] of
        ')':
          begin
            if Depth = 0 then
              raise Bad('closing bracket');
            Inc(P);
            Exit;
          end;
        '(':
          begin
            Inc(P);
            Item := TImapNode.Create(nkList);
            List.FItems.Add(Item);
            ReadItems(Item, Depth + 1);
          end;
        '"': List.FItems.Add(TImapNode.Create(nkString, Quoted));
        '{': List.FItems.Add(TImapNode.Create(nkString, Literal));
      else
        Word := Atom;
        if Word = 'NIL' then
          List.FItems.Add(TImapNode.Create(nkNil))
        else
          List.FItems.Add(TImapNode.Create(nkAtom, Word));
      end;
    end;
  end;

  { The words after OK, NO and BAD are for people and follow no grammar. }
  function IsStatus(List: TImapNode): Boolean;
  var
    First, Second: Integer;
    Status: string;
  begin
    First := Pos(' ', Line);
    if First = 0 then
      Exit(False);
    Second := Pos(' ', Line, First + 1);
    if Second = 0 then
      Second := Length(Line) + 1;
    Status := UpperCase(Copy(Line, First + 1, Second - First - 1));
    Result := (Status = 'OK') or (Status = 'NO') or (Status = 'BAD')
      or (Status = 'BYE') or (Status = 'PREAUTH');
    if not Result then
      Exit;
    List.FItems.Add(TImapNode.Create(nkAtom, Copy(Line, 1, First - 1)));
    List.FItems.Add(TImapNode.Create(nkAtom, Status));
    List.FItems.Add(TImapNode.Create(nkString, Copy(Line, Second + 1, MaxInt)));
  end;

begin
  Total := 0;
  NextLine;
  Result := TImapNode.Create(nkList);
  try
    if not IsStatus(Result) then
      ReadItems(Result, 0);
    if Result.Count < 2 then
      raise Bad('short line');
  except
    Result.Free;
    raise;
  end;
end;

{ After each literal's length the server must first say that it is ready. }
procedure TImapClient.SendLiterals(const Command: RawByteString);
var
  Start, Eol, Brace, Size: Integer;
  Line: RawByteString;
begin
  Start := 1;
  while True do
  begin
    { a literal begins with its length in curly brackets, at the end of a line }
    Eol := Pos(#13#10, Command, Start);
    if Eol = 0 then
      Break;
    Brace := Eol;
    while Command[Brace] <> '{' do
      Dec(Brace);
    Size := StrToInt(Copy(Command, Brace + 1, Eol - Brace - 2));
    FConnection.Write(Copy(Command, Start, Eol + 2 - Start));
    Line := FConnection.ReadLine;
    Trace('< ' + Line);
    if (Line = '') or (Line[1] <> '+') then
      raise EImap.CreateFmt('%s did not accept the command: %s', [FConnection.Host, Line]);
    FConnection.Write(Copy(Command, Eol + 2, Size));
    Start := Eol + 2 + Size;
  end;
  FConnection.Write(Copy(Command, Start, MaxInt) + #13#10);
end;

function TImapClient.Run(const Command: RawByteString; const Shown: string): TFPList;
var
  Tag, Status: string;
  Answer: TImapNode;
begin
  Inc(FTag);
  Tag := 'E' + IntToStr(FTag);
  if Shown <> '' then
    Trace('> ' + Tag + ' ' + Shown)
  else
    Trace('> ' + Tag + ' ' + Command);
  SendLiterals(Tag + ' ' + Command);
  Result := TFPList.Create;
  try
    while True do
    begin
      Answer := ReadAnswer;
      Result.Add(Answer);
      Status := Answer[1].Text;
      if Answer[0].Text = Tag then
      begin
        if Status = 'OK' then
          Exit;
        if Status = 'NO' then
          raise EImap.CreateFmt('%s refused: %s', [FConnection.Host, Answer[2].Text]);
        raise EImap.CreateFmt('%s did not understand: %s', [FConnection.Host, Answer[Answer.Count - 1].Text]);
      end;
      if (Status = 'BYE') and (Answer.Count = 3) then
        raise EImap.CreateFmt('%s ended the connection: %s', [FConnection.Host, Answer[2].Text]);
    end;
  except
    FreeNodes(Result);
    raise;
  end;
end;

procedure TImapClient.RunQuietly(const Command: RawByteString; const Shown: string);
begin
  FreeNodes(Run(Command, Shown));
end;

procedure TImapClient.Login(const User, Password: string);
begin
  if not FConnection.Encrypted then
    raise EImap.Create('A password is never sent without encryption.');
  try
    RunQuietly('LOGIN ' + ImapString(User) + ' ' + ImapString(Password),
      'LOGIN ' + User + ' (password not shown)');
  except
    on E: EImap do
      raise EImapLogin.Create(E.Message);
  end;
end;

function TImapClient.Folders: TImapFolders;
const
  Purposes: array[0..6] of string = ('All', 'Archive', 'Drafts', 'Flagged', 'Junk', 'Sent', 'Trash');
var
  Answers: TFPList;
  Answer: TImapNode;
  Folder: TImapFolder;
  Name: string;
  I: Integer;
begin
  Result := nil;
  Answers := Run('LIST "" "*"');
  try
    { * LIST (flags) "/" name }
    for I := 0 to Answers.Count - 1 do
    begin
      Answer := TImapNode(Answers[I]);
      if (Answer.Count < 5) or not SameText(Answer[1].Text, 'LIST') then
        Continue;
      Folder.RawName := Answer[4].Text;
      if SameText(Folder.RawName, 'INBOX') then
        Folder.Name := 'In'
      else
        Folder.Name := DecodeMailboxName(Folder.RawName);
      Folder.Selectable := not (Answer[2].Has('\Noselect') or Answer[2].Has('\NonExistent'));
      Folder.Use := '';
      for Name in Purposes do
        if Answer[2].Has('\' + Name) then
          Folder.Use := Name;
      SetLength(Result, Length(Result) + 1);
      Result[High(Result)] := Folder;
    end;
  finally
    FreeNodes(Answers);
  end;
end;

procedure TImapClient.Open(const RawName: RawByteString);
var
  Answers: TFPList;
  Answer: TImapNode;
  I: Integer;
begin
  FMessages := 0;
  Answers := Run('EXAMINE ' + ImapString(RawName));
  try
    for I := 0 to Answers.Count - 1 do
    begin
      Answer := TImapNode(Answers[I]);
      if (Answer.Count = 3) and SameText(Answer[2].Text, 'EXISTS') then
        FMessages := StrToDWordDef(Answer[1].Text, 0);
    end;
  finally
    FreeNodes(Answers);
  end;
end;

function TImapClient.Newest(Count: Integer): TImapSummaries;
var
  Answers: TFPList;
  Answer, Data, Value: TImapNode;
  Summary: TImapSummary;
  First: LongWord;
  I, J: Integer;
begin
  Result := nil;
  if (FMessages = 0) or (Count <= 0) then
    Exit;
  First := 1;
  if FMessages > LongWord(Count) then
    First := FMessages - LongWord(Count) + 1;
  Answers := Run(Format('FETCH %d:%d (UID FLAGS RFC822.SIZE BODY.PEEK[HEADER.FIELDS (FROM TO DATE SUBJECT)])',
    [First, FMessages]));
  try
    for I := 0 to Answers.Count - 1 do
    begin
      Answer := TImapNode(Answers[I]);
      if (Answer.Count <> 4) or not SameText(Answer[2].Text, 'FETCH') then
        Continue;
      Data := Answer[3];
      Value := Data.After('UID');
      if Value = nil then
        Continue;  { news about another message, not an answer to this }
      Summary.Uid := StrToDWordDef(Value.Text, 0);
      Value := Data.After('FLAGS');
      Summary.Seen := (Value <> nil) and Value.Has('\Seen');
      Value := Data.After('RFC822.SIZE');
      Summary.Size := 0;
      if Value <> nil then
        Summary.Size := StrToInt64Def(Value.Text, 0);
      Summary.Header := '';
      for J := 0 to Data.Count - 2 do
        if (Data[J].Kind = nkAtom) and (Pos('BODY[HEADER', UpperCase(Data[J].Text)) = 1) then
          Summary.Header := Data[J + 1].Text;
      SetLength(Result, Length(Result) + 1);
      Result[High(Result)] := Summary;
    end;
  finally
    FreeNodes(Answers);
  end;
end;

function TImapClient.Message(Uid: LongWord): RawByteString;
var
  Answers: TFPList;
  Answer, Value: TImapNode;
  I: Integer;
begin
  Answers := Run(Format('UID FETCH %d (BODY.PEEK[])', [Uid]));
  try
    for I := 0 to Answers.Count - 1 do
    begin
      Answer := TImapNode(Answers[I]);
      if (Answer.Count <> 4) or not SameText(Answer[2].Text, 'FETCH') then
        Continue;
      Value := Answer[3].After('BODY[]');
      if (Value <> nil) and (Value.Kind = nkString) then
        Exit(Value.Text);
    end;
  finally
    FreeNodes(Answers);
  end;
  raise EImap.CreateFmt('There is no message %d in this mailbox.', [Uid]);
end;

end.
