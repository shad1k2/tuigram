## Тесты модели данных: чаты, сообщения, режимы, поиск.
import ../src/tui/model

var failed = 0

proc check(label: string, cond: bool) =
  if cond:
    echo "  ok  ", label
  else:
    echo "  FAIL ", label
    inc failed

echo "model:"

var s: AppState
s.seedDemo()

check("чаты засеяны", s.chats.len == 10)
check("сообщения засеяны", s.messages.len == 20)
check("курсор на первом чате", s.cursor == 0)
check("режим NORMAL", s.mode == mNormal)

# currentChat
let c = s.currentChat
check("currentChat вернул чат", c != nil)
check("currentChat — первый", c.id == s.chats[0].id)

# чаты вне диапазона
var s2: AppState
check("currentChat вне диапазона -> nil", s2.currentChat == nil)

# сообщения по чату
let msgs = s.chatMessages(s.chats[0].id)
check("сообщения фильтруются по чату", msgs.len == 2)

# поиск
s.query = "scheme"
let visible = s.visibleChats()
check("поиск находит 1 чат", visible.len == 1)
check("поиск находит нужный", visible[0].title == "Scheme-туториал")
s.query = ""
check("пустой запрос -> все чаты", s.visibleChats().len == 10)

# добавление сообщения обновляет превью и unread
var s3: AppState
let ch = newChat(42, "Тестовый чат")
s3.addChat(ch)
s3.addMessage(newMessage(42, "вася", "привет"))
check("превью обновилось", s3.chats[0].lastMessage == "привет")
check("unread вырос", s3.chats[0].unread == 1)
s3.addMessage(newMessage(42, "me", "ответ", true))
check("своё сообщение не в unread", s3.chats[0].unread == 1)

# режимы
var s4: AppState
s4.setMode(mChat)
check("setMode меняет режим", s4.mode == mChat)
s4.setMode(mNormal)
check("setMode обратно", s4.mode == mNormal)

# чат вне диапазона курсора
var s5: AppState
s5.chats = @[]
check("currentChat при пустом списке -> nil", s5.currentChat == nil)

if failed > 0:
  echo "провалено: ", failed
  quit(1)
echo "готово"
