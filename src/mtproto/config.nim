## Конфигурация TuiGram.
## api_id/api_hash берём из окружения или tuigram.conf (не коммитим их!).

import std/[os, strutils, parsecfg, tables]
type
  TransportKind* = enum
    tkDirectTcp  ## обычный MTProto TCP (для стран без блокировок)
    tkWsProxy    ## MTProto поверх WSS через tg-ws-proxy (Cloudflare Worker)

  AppConfig* = object
    apiId*: int
    apiHash*: string
    dcId*: int
    transport*: TransportKind
    ## WSS-адрес нашего tg-ws-proxy воркера, например:
    ## wss://tuigram-proxy.<acc>.workers.dev/mtproto?dc=2
    wsProxyUrl*: string
    deviceModel*: string
    systemVersion*: string
    appVersion*: string

const
  ## Публичные ключи официального Telegram Desktop: их можно использовать,
  ## чтобы войти без собственных api_id/api_hash (только телефон + код).
  defaultApiId* = 2040
  defaultApiHash* = "b18441a1ff607e10a989891a5462e627"

proc loadAppConfig*(): AppConfig =
  result.dcId = 2 # Амстердам — привычный дефолт
  result.transport = tkDirectTcp
  result.deviceModel = "tuigram-tui"
  result.systemVersion = "posix"
  result.appVersion = "0.1.0"

  # окружение имеет приоритет
  if existsEnv "TUIGRAM_API_ID":
    result.apiId = parseInt(getEnv "TUIGRAM_API_ID")
  if existsEnv "TUIGRAM_API_HASH":
    result.apiHash = getEnv "TUIGRAM_API_HASH"
  if existsEnv "TUIGRAM_WS_PROXY":
    result.wsProxyUrl = getEnv "TUIGRAM_WS_PROXY"
    if result.wsProxyUrl.len > 0:
      result.transport = tkWsProxy

  # затем tuigram.conf (format parsecfg: key = value в секции "")
  let confPath = getAppDir() / "tuigram.conf"
  if fileExists confPath:
    var pc: parsecfg.Config
    try:
      pc = loadConfig(confPath)
    except CatchableError as e:
      stderr.writeLine("tuigram.conf: " & e.msg)
      return
    # parsecfg хранит данные по секциям; наши ключи лежат в секции ""
    let section = if pc.hasKey(""): pc[""] else: nil
    if section != nil:
      if section.hasKey("api_id"): result.apiId = section["api_id"].parseInt
      if section.hasKey("api_hash"): result.apiHash = section["api_hash"]
      if section.hasKey("ws_proxy"):
        result.wsProxyUrl = section["ws_proxy"]
        if result.wsProxyUrl.len > 0:
          result.transport = tkWsProxy
      if section.hasKey("dc"): result.dcId = section["dc"].parseInt

  # Нет своих ключей (или hash битый/короткий) — берём публичную пару
  # Telegram Desktop, чтобы вход работал «из коробки», без api_hash.
  if result.apiId <= 0 or result.apiHash.len < 32:
    result.apiId = defaultApiId
    result.apiHash = defaultApiHash

proc validate*(c: AppConfig): seq[string] =
  ## Возвращает список ошибок (пустой = ок).
  var errs: seq[string]
  if c.apiId <= 0:
    errs.add "api_id не задан: TUIGRAM_API_ID или tuigram.conf"
  if c.apiHash.len < 32:
    errs.add "api_hash не задан: TUIGRAM_API_HASH или tuigram.conf"
  if c.transport == tkWsProxy and c.wsProxyUrl.len == 0:
    errs.add "transport=ws-proxy, но ws_proxy URL не указан"
  errs
