# Package

version       = "0.1.0"
author        = "tuigram vibe coders"
description   = "Terminal Telegram client: Nim core + Chicken Scheme scripting"
license       = "MIT"
srcDir        = "src"
bin           = @["tuigram"]


# Dependencies

requires "nim >= 2.0.0"
requires "nimcrypto >= 0.2.0"   # sha/aes для MTProto

# Системные зависимости (не nimble-пакеты):
#   libchicken-dev  — встроенный интерпретатор Scheme (-lchicken)
#   libssl-dev      — OpenSSL BIGNUM/AES/SHA (-lcrypto)