;; TuiGram user scripts — Chicken Scheme
;;
;; Здесь живут хоткеи, макросы и фильтры.
;; Всё это дело выполняется прямо в рантайме клиента.
;;
;; Доступные хуки:
;;   (on-boot)                       — при старте клиента
;;   (on-key mode key keytext)       — нажатие клавиши
;;   (on-message chat-id from text)   — входящее сообщение
;;   (on-command cmd args)            — пользовательская команда :cmd
;;
;; Хук возвращает список действий:
;;   (status "текст") (chat-up) (chat-down) (send "текст") (ghost)
;;   (mode "normal") (focus 3) (quit) (reload)

;; --- пример: приветствие при старте ---
(define (on-boot)
  '((status "TuiGram запущен — :help для справки")))

;; --- пример: счётчик нажатий в статус-строке ---
(define keypresses 0)

(define (on-key mode key keytext)
  (set! keypresses (+ keypresses 1))
  '())

;; --- пример: реакция на конкретную клавишу ---
;; (define (on-key mode key keytext)
;;   (if (and (equal? mode "normal") (equal? key "g"))
;;       '((status "переход наверх") (chat-up))
;;       '()))
