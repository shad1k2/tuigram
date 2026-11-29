## TuiGram — точка входа.
##
## Nim владеет main() и главным циклом; Scheme (встроенный libchicken)
## — слой плагинов: хоткеи, макросы, фильтры.

import std/[os, asyncdispatch]
import tui/app
import scheme/bridge

const
  bootstrapPath = "src/scheme/bootstrap.scm"
  userScriptPath = "scripts/user.scm"
  pluginDir = "plugins"

proc findFile(name: string): string =
  ## Ищет файл рядом с бинарником, затем в исходниках (для запуска из репо).
  let exeDir = getAppDir()
  for candidate in [exeDir / name, exeDir / ".." / name, name,
                    "src/scheme/" / name]:
    if fileExists(candidate):
      return candidate
  ""

proc main() =
  var a = newApp()
  a.bridge = Bridge()

  if not a.bridge.init():
    stderr.writeLine("Scheme-рантайм не поднялся: " & a.bridge.lastError)
  else:
    let boot = findFile(bootstrapPath)
    if boot.len > 0:
      if not a.bridge.evalFile(boot):
        stderr.writeLine("bootstrap не загрузился: " & a.bridge.lastError)
    let user = findFile(userScriptPath)
    if user.len > 0:
      if not a.bridge.evalFile(user):
        stderr.writeLine("user.scm не загрузился: " & a.bridge.lastError)
    let plugins = findFile(pluginDir)
    if plugins.len > 0:
      a.bridge.loadPluginDir(plugins)

  waitFor a.boot()
  waitFor a.run()
  a.shutdown()

when isMainModule:
  main()
