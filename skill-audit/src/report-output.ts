import { closeSync, mkdtempSync, openSync, renameSync, rmSync, writeFileSync } from "fs";
import { dirname, join, resolve } from "path";

/** Atomically replace the destination entry, never following its final link. */
export function writeReport(path: string, content: string): void {
  const destination = resolve(path);
  const temporary = mkdtempSync(join(dirname(destination), ".skill-audit-report-"));
  try {
    const file = join(temporary, "report");
    const fd = openSync(file, "wx", 0o600);
    try {
      writeFileSync(fd, content, "utf8");
    } finally {
      closeSync(fd);
    }
    renameSync(file, destination);
  } finally {
    rmSync(temporary, { recursive: true, force: true });
  }
}
