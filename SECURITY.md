# Безопасность

scrubgate скрывает секреты эвристически, поэтому пропуски возможны. Это ожидаемая ошибка проекта, о ней стоит сообщать.

**Как сообщить**

- Секрет известного формата прошёл фильтр или метка подставилась не туда: откройте issue и опишите формат. **Не публикуйте настоящие ключи и пароли**, замените их выдуманными той же длины и вида.
- Что-то серьёзнее (например, секрет оказался в журнале, прокси доступен из сети без вашего ведома, обход фильтра): используйте Security, затем Report a vulnerability на странице репозитория, если эта кнопка включена. Если нет, откройте issue без подробностей эксплуатации и попросите связаться.

**Поддерживается** только последняя версия.

---

scrubgate redacts secrets heuristically, so misses are possible and worth reporting. Please never post real keys or passwords: use fake values of the same shape. For anything serious (secrets in the audit log, unexpected network exposure, filter bypass) use "Report a vulnerability" under the Security tab if available, otherwise open an issue without exploit details. Only the latest version is supported.
