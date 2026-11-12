;;; TuiGram — bootstrap для Scheme-плагинов.
;;;
;;; Этот файл загружается в Scheme-рантайм при старте клиента.
;;; Дальше подгружаются плагины из scripts/user.scm и plugins/*.scm.
;;;
;;; Протокол Nim ↔ Scheme:
;;;   Nim вызывает:  (tuigram-call "on-key" "normal" "kChar" "j")
;;;   Scheme отвечает списком действий S-выражением:
;;;       ((status "текст") (chat-up) (send "привет"))
;;;   Каждое действие — список: (имя "аргумент").
;;;
;;; Доступные действия:
;;;   (status "текст")      — показать текст в строке статуса
;;;   (chat-up) (chat-down) — перемещение по списку чатов
;;;   (focus 3)             — выбрать чат с индексом 3
;;;   (send "текст")        — отправить сообщение в текущий чат
;;;   (message "id" "от кого" "текст") — входящее сообщение
;;;   (mode "normal|chat|input|search|help") — сменить режим
;;;   (ghost)               — переключить ghost mode
;;;   (reload)              — перечитать плагины
;;;   (quit)                — выход
;;;
;;; ВАЖНО: используется только core R5RS — в сборке Chicken 5, что стоит
;;; в системе, модуль (chicken base) пустой (нет hash-table, guard,
;;; string-search). Поэтому реестр хуков — на alist, а поиск подстроки
;;; написан вручную.
;;;
;;; Хуки резолвятся ПО ИМЕНИ через eval в момент вызова — так плагин
;;; может переопределить on-key обычным define, и это сразу подхватится.

;;; Хуки по умолчанию. Плагины переопределяют их через define.
(define (on-boot) '())
(define (on-key mode key keytext) '())
(define (on-message chat-id from text) '())
(define (on-command cmd args) '())

;;; Хелперы для плагинов -------------------------------------------------

;;; Свой поиск подстроки: string-search в этой сборке недоступен.
(define (str-contains? haystack needle)
  (let ((n (string-length haystack)) (m (string-length needle)))
    (let loop ((i 0))
      (cond ((> (+ i m) n) #f)
            ((equal? (substring haystack i (+ i m)) needle) #t)
            (else (loop (+ i 1)))))))

;;; Прячем чаты по регулярке (подмножество regexp в Chicken).
(define (hide-chat? chat-title pattern)
  (and pattern (str-contains? chat-title pattern)))

;;; Список известных имён хуков: проверяем по нему ДО eval, иначе
;;; неизвестное имя даст ошибку "unbound variable".
;;; Плагин может добавить своё имя через define-hook.
(define tuigram-known-hooks
  (list (cons "on-boot" #t)
        (cons "on-key" #t)
        (cons "on-message" #t)
        (cons "on-command" #t)))

;;; Список действий: (tuigram-actions (status "привет") (chat-up))
(define (tuigram-actions . actions) actions)

;;; Плагин может зарегистрировать свой хук:
;;;   (define-hook "my-hook" (lambda (a b) ...))
(define (define-hook name proc)
  (if (not (assoc name tuigram-known-hooks))
      (set! tuigram-known-hooks
            (cons (cons name #t) tuigram-known-hooks)))
  name)

;;; Резолв хука по имени: ищем глобальную переменную с таким именем.
;;; Если её нет или это не процедура — возвращаем #f.
(define (tuigram-hook-proc name)
  (let ((value (eval (string->symbol name))))
    (if (procedure? value) value #f)))

;;; Точка входа из Nim: (tuigram-call "on-key" "normal" "kChar" "j")
;;; Возвращает список действий или '(), если хука нет.
;;;
;;; ВАЖНО: именно '() (кавыченный), а не (): в Chicken "сырой" пустой
;;; список нельзя напечатать — CHICKEN_eval_string_to_string падает с
;;; "illegal non-atomic object: ()". Кавыченный '() печатается как "()".
(define (tuigram-call hook-name . args)
  (if (assoc hook-name tuigram-known-hooks)
      (let ((proc (tuigram-hook-proc hook-name)))
        (if proc
            (let ((result (apply proc args)))
              (if (list? result) result '()))
            '()))
      '()))
