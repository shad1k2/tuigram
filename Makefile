# TuiGram: Nim core + встроенный Chicken Scheme (libchicken)
#
# Chicken подключается как библиотека (-lchicken): плагины .scm
# выполняются в рантайме, поэтому пересборка при изменении плагина
# не нужна (есть горячая перезагрузка по :reload).

NIM     ?= nim
CHICKEN ?= csc
CC      ?= cc

NIM_SRC   = src/tuigram.nim
TARGET    = build/tuigram

# Флаги линковки Chicken: заголовки не нужны (свои extern-прототипы
# в src/scheme/bridge.nim), нужен только сам libchicken.
LDFLAGS   ?= -lchicken

.PHONY: all run clean test live schema

all: $(TARGET)

$(TARGET): $(NIM_SRC) $(wildcard src/*/*.nim) $(wildcard src/*.nim)
	mkdir -p build
	$(NIM) c --outdir:build -o:$(TARGET) $(NIM_SRC)

run: $(TARGET)
	./$(TARGET)

# Тесты: юнит-тесты моста, модели и S-парсера
test: $(TARGET)
	mkdir -p build
	$(NIM) c --hints:off --outdir:build -o:build/sexp_test tests/sexp_test.nim
	./build/sexp_test
	$(NIM) c --hints:off --outdir:build -o:build/model_test tests/model_test.nim
	./build/model_test
	$(NIM) c --hints:off --outdir:build -o:build/bridge_test tests/bridge_test.nim
	./build/bridge_test
	$(NIM) c --hints:off --outdir:build -o:build/tlparser_test tests/tlparser_test.nim
	./build/tlparser_test

# Интерактивный вход без TUI: ./build/login
login:
	mkdir -p build
	$(NIM) c --hints:off --outdir:build -o:build/login tests/login_test.nim

# Живой тест: реальная сеть до DC2 (обфускация + рукопожатие auth_key).
# Telegram троттлит создание ключей с одного IP — при -404 подожди пару минут.
live:
	mkdir -p build
	$(NIM) c --hints:off --outdir:build -o:build/live_test -d:release --path:src tests/live_test.nim
	./build/live_test

# скачиваем TL-схемы: API (методы) и MTProto (сервисный слой)
schema:
	mkdir -p src/mtproto/schema
	curl -sL --retry 3 -o src/mtproto/schema/api.tl \
		https://raw.githubusercontent.com/tdlib/td/master/td/generate/scheme/telegram_api.tl
	@echo "api.tl: $$(wc -l < src/mtproto/schema/api.tl) строк"
	@echo "mtproto.tl лежит в репозитории (core.telegram.org/schema/mtproto)"

clean:
	rm -rf build
