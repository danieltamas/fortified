# Release log

## 0.2.1 (2026-12-16)

**Fix: backups of large databases no longer fail after a good dump.** After each dump, fortified counts the rows in every table, and the restore check loads the dump into a throwaway container. Both steps had a 60-second limit. On a large database (tens of GB, hundreds of tables) the backup failed after the dump had already finished, with a misleading `exit 0` error. Both steps now get the same 6-hour limit as the dump itself.

A command that times out over SSH now says so (`no response within ..., killed client-side`) instead of reporting `exit 0`.
