## Диалоги и история сообщений: messages.getDialogs / getHistory,
## отправка сообщений через messages.sendMessage.

import std/[asyncdispatch, tables, strutils, options]
import nimcrypto/sysrand
import schema/serial
import schema/tlparser
import api
import client

type
  PeerRef* = object
    kind*: string        ## "user" | "chat" | "channel"
    id*: int64
    accessHash*: int64

  Entity* = object
    peer*: PeerRef
    title*: string
    username*: string
    isBot*: bool
    isMegagroup*: bool
    phone*: string

  DialogInfo* = object
    peer*: PeerRef
    title*: string
    unread*: int
    pinned*: bool
    topMessage*: int
    lastText*: string
    lastDate*: int64
    lastOut*: bool
    isBot*: bool
    isMegagroup*: bool

  MessageInfo* = object
    id*: int64
    date*: int64
    text*: string
    mine*: bool
    senderName*: string
    fromPeer*: PeerRef

proc strBytes(s: string): seq[byte] =
  result = newSeq[byte](s.len)
  for i in 0 ..< s.len:
    result[i] = s[i].byte

proc peerFromTl(v: TlValue): PeerRef =
  ## peerUser / peerChat / peerChannel -> PeerRef.
  if v == nil or v.kind != tlObject:
    return PeerRef(kind: "", id: 0)
  case v.ctorName
  of "peerUser":
    PeerRef(kind: "user", id: v.fieldInt("user_id"))
  of "peerChat":
    PeerRef(kind: "chat", id: v.fieldInt("chat_id"))
  of "peerChannel":
    PeerRef(kind: "channel", id: v.fieldInt("channel_id"))
  else:
    PeerRef(kind: "", id: 0)

proc inputPeer*(p: PeerRef): TlValue =
  ## PeerRef -> InputPeer для запросов API.
  var f = newTable[string, TlValue]()
  case p.kind
  of "user":
    f["user_id"] = newLong(p.id)
    f["access_hash"] = newLong(p.accessHash)
    newCtor("inputPeerUser", f)
  of "chat":
    f["chat_id"] = newLong(p.id)
    newCtor("inputPeerChat", f)
  of "channel":
    f["channel_id"] = newLong(p.id)
    f["access_hash"] = newLong(p.accessHash)
    newCtor("inputPeerChannel", f)
  else:
    newCtor("inputPeerEmpty", newTable[string, TlValue]())

proc entityFromUser(u: TlValue): Entity =
  var name = u.fieldStr("first_name")
  let last = u.fieldStr("last_name")
  if last.len > 0:
    name = (name & " " & last).strip()
  if name.len == 0:
    name = u.fieldStr("username", "User")
  let id = u.fieldInt("id")
  var ah = int64(0)
  if u.field("access_hash") != nil:
    ah = u.fieldInt("access_hash")
  result = Entity(
    peer: PeerRef(kind: "user", id: id, accessHash: ah),
    title: name,
    username: u.fieldStr("username"),
    isBot: u.fieldBool("bot"),
    phone: u.fieldStr("phone"),
  )

proc entityFromChat(ch: TlValue): Entity =
  let id = ch.fieldInt("id")
  var ah = int64(0)
  if ch.field("access_hash") != nil:
    ah = ch.fieldInt("access_hash")
  let kind = if ch.ctorName == "channel" or ch.ctorName == "channelForbidden":
               "channel"
             else:
               "chat"
  result = Entity(
    peer: PeerRef(kind: kind, id: id, accessHash: ah),
    title: ch.fieldStr("title", $id),
    username: ch.fieldStr("username"),
    isMegagroup: ch.fieldBool("megagroup"),
  )

proc shortMessageText(m: TlValue): string =
  ## Текст сообщения (media -> пометка).
  if m == nil or m.kind != tlObject:
    return ""
  case m.ctorName
  of "message":
    let text = m.fieldStr("message")
    if text.len > 0: return text
    if m.field("media") != nil: return "[медиа]"
    return ""
  of "messageService":
    return "[сервис]"
  of "messageEmpty":
    return ""
  else:
    return ""

proc collectMessages(messages: seq[TlValue]):
    Table[int64, TlValue] =
  result = initTable[int64, TlValue]()
  for m in messages:
    if m != nil and m.kind == tlObject and m.field("id") != nil:
      result[m.fieldInt("id")] = m

proc getDialogs*(c: Client, schema: TlSchema,
                 limit = 100): Future[seq[DialogInfo]] {.async.} =
  ## messages.getDialogs: список чатов с последним сообщением.
  let body = schema.buildNamed("messages.getDialogs", [
    ("offset_date", newInt(0)),
    ("offset_id", newInt(0)),
    ("offset_peer", newCtor("inputPeerEmpty", newTable[string, TlValue]())),
    ("limit", newInt(limit.int64)),
    ("hash", newLong(0)),
  ])
  let res = await c.request(body, 40000)
  let v = schema.parseResponse(res)
  if v == nil or v.kind != tlObject:
    raise newException(MtprotoError, "messages.getDialogs: пустой ответ")
  if v.ctorName notin ["messages.dialogs", "messages.dialogsSlice"]:
    raise newException(MtprotoError, "messages.getDialogs: " & v.ctorName)

  # индексы сущностей
  var users = initTable[int64, Entity]()
  for u in v.fieldVec("users"):
    if u != nil and u.kind == tlObject:
      let e = entityFromUser(u)
      users[e.peer.id] = e
  var chats = initTable[int64, Entity]()
  for ch in v.fieldVec("chats"):
    if ch != nil and ch.kind == tlObject:
      let e = entityFromChat(ch)
      chats[e.peer.id] = e
  let msgs = collectMessages(v.fieldVec("messages"))

  for d in v.fieldVec("dialogs"):
    if d == nil or d.kind != tlObject:
      continue
    var info = DialogInfo()
    info.peer = peerFromTl(d.field("peer"))
    info.pinned = d.fieldBool("pinned")
    info.unread = int(d.fieldInt("unread_count", 0))
    info.topMessage = int(d.fieldInt("top_message", 0))
    var entity: Entity
    if info.peer.kind == "user":
      entity = users.getOrDefault(info.peer.id)
    elif info.peer.kind in ["chat", "channel"]:
      entity = chats.getOrDefault(info.peer.id)
    info.title = if entity.title.len > 0: entity.title else: $info.peer.id
    info.isBot = entity.isBot
    info.isMegagroup = entity.isMegagroup
    # access_hash из сущности (для отправки сообщений)
    if info.peer.accessHash == 0:
      info.peer.accessHash = entity.peer.accessHash
    if msgs.hasKey(info.topMessage.int64):
      let m = msgs[info.topMessage.int64]
      info.lastText = shortMessageText(m)
      info.lastDate = m.fieldInt("date", 0)
      info.lastOut = m.fieldBool("out")
    result.add info

proc getHistory*(c: Client, schema: TlSchema, peer: PeerRef,
                 limit = 50): Future[seq[MessageInfo]] {.async.} =
  ## messages.getHistory для выбранного чата.
  let body = schema.buildNamed("messages.getHistory", [
    ("peer", inputPeer(peer)),
    ("offset_id", newInt(0)),
    ("offset_date", newInt(0)),
    ("add_offset", newInt(0)),
    ("limit", newInt(limit.int64)),
    ("max_id", newInt(0)),
    ("min_id", newInt(0)),
    ("hash", newLong(0)),
  ])
  let res = await c.request(body, 40000)
  let v = schema.parseResponse(res)
  if v == nil or v.kind != tlObject:
    raise newException(MtprotoError, "messages.getHistory: пустой ответ")
  if v.ctorName notin ["messages.messages", "messages.messagesSlice",
                       "messages.channelMessages"]:
    raise newException(MtprotoError, "messages.getHistory: " & v.ctorName)

  var users = initTable[int64, Entity]()
  for u in v.fieldVec("users"):
    if u != nil and u.kind == tlObject:
      let e = entityFromUser(u)
      users[e.peer.id] = e
  var chats = initTable[int64, Entity]()
  for ch in v.fieldVec("chats"):
    if ch != nil and ch.kind == tlObject:
      let e = entityFromChat(ch)
      chats[e.peer.id] = e

  for m in v.fieldVec("messages"):
    if m == nil or m.kind != tlObject or m.ctorName != "message":
      continue
    var mi = MessageInfo()
    mi.id = m.fieldInt("id")
    mi.date = m.fieldInt("date", 0)
    mi.text = shortMessageText(m)
    mi.mine = m.fieldBool("out")
    let fromId = m.field("from_id")
    if fromId != nil:
      mi.fromPeer = peerFromTl(fromId)
      if mi.fromPeer.kind == "user" and users.hasKey(mi.fromPeer.id):
        mi.senderName = users[mi.fromPeer.id].title
    if mi.senderName.len == 0 and mi.mine:
      mi.senderName = "me"
    result.add mi

proc sendText*(c: Client, schema: TlSchema, peer: PeerRef,
               text: string): Future[int64] {.async.} =
  ## messages.sendMessage; возвращает random_id (id ответа ищем в updates).
  var randomBytesArr = newSeq[byte](8)
  discard randomBytes(randomBytesArr)
  var randomId: int64
  for i in 0 ..< 8:
    randomId = (randomId shl 8) or int64(randomBytesArr[i])
  if randomId == 0: randomId = 1
  let body = schema.buildNamed("messages.sendMessage", [
    ("peer", inputPeer(peer)),
    ("message", newStr(text)),
    ("random_id", newLong(randomId)),
  ])
  discard await c.request(body, 40000)
  result = randomId