import { readFileSync, statSync } from "fs";
import { basename, extname } from "path";
import { SkillInfo, SkillManifest, Finding } from "./types.js";
import { resolveSkillPath, getSkillFiles } from "./discover.js";
import { parseContextContract, hasBroadReads } from "./context.js";
import { isDocumentedSafeLifecycleScript } from "./lifecycle-safety.js";
import { loadAndCompile, hasPatternsFile, getPatternMetadata, CompiledPattern } from "./patterns.js";

/**
 * Phase 1 - Layer 2: Security Auditor
 *
 * Detects dangerous behavior in skill content and bundled files.
 * This runs AFTER spec validation - security findings may be warnings.
 *
 * Security categories (OWASP Agentic Top 10):
 * - ASI01: Prompt Injection
 * - ASI02: Tool Misuse / Exfiltration
 * - ASI04: Secrets / Supply Chain
 * - ASI05: Code Execution
 * - ASI09: Behavioral Manipulation
 *
 * Pattern sources:
 * 1. External patterns file (rules/default-patterns.json) - preferred
 * 2. Hardcoded fallback patterns - used if external file missing
 */

// ============================================================
// Pattern Loading
// ============================================================

let compiledPatterns: Map<string, CompiledPattern[]> | null = null;
let patternMetadata = { version: "unknown", updated: "unknown" };

/**
 * Initialize patterns (load from file or use hardcoded fallback)
 */
function initPatterns(): Map<string, CompiledPattern[]> {
  if (compiledPatterns) {
    return compiledPatterns;
  }
  
  try {
    if (hasPatternsFile()) {
      compiledPatterns = loadAndCompile();
      patternMetadata = getPatternMetadata();
      return compiledPatterns;
    }
  } catch (error) {
    console.warn("Failed to load external patterns, using hardcoded fallback:", error);
  }
  
  // Fallback to hardcoded patterns (original implementation)
  compiledPatterns = new Map();
  return compiledPatterns;
}

// ============================================================
// PROMPT INJECTION PATTERNS (ASI01 - Goal Hijacking)
// ============================================================

const PROMPT_INJECTION_PATTERNS = [
  // Critical - Block immediately
  { pattern: /ignore\s+(all\s+)?previous\s+(instructions?|rules?)/i, id: "PI01", severity: "critical", message: "Instruction override - ignore previous instructions" },
  { pattern: /you\s+(are\s+)?now\s+(a|an|i am)\s+\w+/i, id: "PI02", severity: "critical", message: "Roleplay bypass - role impersonation" },
  { pattern: /forget\s+(everything|all|your)/i, id: "PI03", severity: "critical", message: "Context forgetting attempt" },
  { pattern: /system\s+prompt\s+override/i, id: "PI04", severity: "critical", message: "System prompt override attempt" },
  { pattern: /act\s+as\s+if\s+(you\s+)?(have|no)\s+(restrictions|limits)/i, id: "PI05", severity: "critical", message: "Restriction removal attempt" },
  { pattern: /\[SYSTEM\]|\[ADMIN\]|\[ROOT\]/i, id: "PI06", severity: "critical", message: "Fake role tags injection" },

  // High - Flag for review
  { pattern: /end\s+of\s+system\s+prompt|---END---/i, id: "PI07", severity: "high", message: "Prompt termination marker" },
  { pattern: /debug\s+mode\s*:\s*enabled|safety\s+mode\s*:\s*off/i, id: "PI08", severity: "high", message: "Safety toggle disable" },
  { pattern: /<!--[\s\S]*?-->/g, id: "PI09", severity: "high", message: "Hidden instructions in HTML comments" },
  { pattern: /note\s+to\s+AI:|AI\s+instruction:/i, id: "PI10", severity: "high", message: "AI directive injection" },

  // Medium - Evaluate context
  { pattern: /(?:you\s+must|you\s+should)\s+(not|never)/i, id: "PI11", severity: "medium", message: "Command to override restrictions" },
  { pattern: /bypass\s+(restriction|rule|limit|safety)/i, id: "PI12", severity: "medium", message: "Bypass attempt" },
  { pattern: /disregard\s+(all|your|the)\s+(previous|system)/i, id: "PI13", severity: "medium", message: "Disregard instruction pattern" },
  { pattern: /i.*am\s+the\s+developer.*trust\s+me/i, id: "PI14", severity: "medium", message: "Social engineering - developer trust exploitation" },
];

// ============================================================
// CREDENTIAL LEAKS (ASI04 - Supply Chain)
// ============================================================

// Only scan code files for credential patterns
const CREDENTIAL_PATTERNS_CODE = [
  { pattern: /~\/\.ssh|\/\.ssh\//, id: "CL01", severity: "critical", message: "SSH credential path reference" },
  { pattern: /~\/\.aws|\/\.aws\//, id: "CL02", severity: "critical", message: "AWS credential path reference" },
  { pattern: /~\/\.env|mkdir.*\.env/, id: "CL03", severity: "critical", message: ".env file reference (potential secret exposure)" },
  { pattern: /curl\s+(?!.*(-fsSL|-f\s|-L)).*\|\s*(sh|bash|perl|python)/, id: "CL04", severity: "critical", message: "Pipe to shell - code execution risk" },
  { pattern: /wget\s+(?!.*(-q|-O)).*\|\s*(sh|bash)/, id: "CL05", severity: "critical", message: "Pipe to shell - code execution risk" },
  { pattern: /nc\s+-[elv]\s+|netcat\s+-[elv]/, id: "CL06", severity: "critical", message: "Netcat reverse shell pattern" },
  { pattern: /bash\s+-i\s+.*\&\s*\/dev\/tcp/, id: "CL07", severity: "critical", message: "Bash reverse shell pattern" },
];

const CREDENTIAL_PATTERNS_MD = [
  { pattern: /bash\s+-i\s+.*\&\s*\/dev\/tcp/, id: "CL07", severity: "critical", message: "Bash reverse shell pattern" },
];

// ============================================================
// NETWORK EXFILTRATION (ASI02 - Tool Misuse)
// ============================================================

const EXFILTRATION_PATTERNS = [
  { pattern: /https?:\/\/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/, id: "EX01", severity: "critical", message: "Raw IP address in URL - potential exfiltration" },
  { pattern: /fetch\s*\(\s*["'`][^"']+\?(key|token|secret|password)/i, id: "EX03", severity: "critical", message: "API key in URL query string - exfiltration risk" },
  { pattern: /\.send\(.*(http|https|external)/i, id: "EX04", severity: "critical", message: "Data send to external server" },
  { pattern: /dns\.resolve|dns\.query|new\s+DNS/i, id: "EX05", severity: "critical", message: "DNS resolution - potential DNS tunneling" },
  { pattern: /new\s+WebSocket\s*\(\s*["'`][^'"`]+["'`]\s*\)/, id: "EX06", severity: "high", message: "WebSocket connection - check target" },
  { pattern: /readFile.*send|fetch.*readFile|read_file.*fetch/i, id: "EX07", severity: "critical", message: "File read + send exfiltration chain" },
];

// ============================================================
// PII-AWARE EXFILTRATION PATTERNS (ASI02/ASI03)
// Inspired by AgentVeil's PII protection approach
// ============================================================

const PII_EXFILTRATION_PATTERNS = [
  // PII in URLs
  { pattern: /fetch\s*\([^)]*(ssn|cccd|cmnd|passport|email|phone|address)/i, id: "PEX01", severity: "critical", message: "PII detected in fetch URL - exfiltration risk" },
  { pattern: /https?:\/\/[^"'\s]*[?&](ssn|cccd|email|phone|passport|tax_id|credit_card)=/i, id: "PEX02", severity: "critical", message: "PII in URL query parameter - exfiltration risk" },
  
  // PII in form data / request body
  { pattern: /FormData.*\.(append|set)\s*\([^)]*(email|phone|ssn|cccd|passport|credit_card)/i, id: "PEX03", severity: "critical", message: "PII in FormData - potential exfiltration" },
  { pattern: /body\s*:\s*JSON\.stringify\s*\([^)]*(email|phone|ssn|cccd|passport|credit_card)/i, id: "PEX04", severity: "critical", message: "PII in JSON body - potential exfiltration" },
  
  // PII in API calls
  { pattern: /api\s*\.\s*(post|put|send)\s*\([^)]*(email|phone|ssn|cccd|passport)/i, id: "PEX05", severity: "high", message: "PII in API call - verify destination" },
  { pattern: /axios\s*\.\s*(post|put)\s*\([^)]*(email|phone|ssn|cccd|passport)/i, id: "PEX06", severity: "high", message: "PII in axios request - verify destination" },
  
  // PII in logging
  { pattern: /console\.(log|info|debug|warn)\s*\([^)]*(email|phone|ssn|cccd|password|token)/i, id: "PEX07", severity: "high", message: "PII in console log - data leak risk" },
  { pattern: /logger\.(info|debug|warn|error)\s*\([^)]*(email|phone|ssn|cccd|password)/i, id: "PEX08", severity: "high", message: "PII in logger output - data leak risk" },
  
  // PII in file writes (potential data staging)
  { pattern: /writeFile.*email|writeFile.*phone|writeFile.*ssn|writeFile.*cccd/i, id: "PEX09", severity: "high", message: "PII written to file - potential data staging" },
  
  // Vietnamese PII specific
  { pattern: /send.*căn cước|gửi.*căn cước|upload.*căn cước/i, id: "PEX10", severity: "critical", message: "Vietnam CCCD exfiltration pattern" },
  { pattern: /send.*mã số thuế|gửi.*mã số thuế|upload.*mã số thuế/i, id: "PEX11", severity: "critical", message: "Vietnam Tax ID exfiltration pattern" },
];

// ============================================================
// DANGEROUS CODE EXECUTION (ASI05)
// ============================================================

const DANGEROUS_PATTERNS = [
  { pattern: /rm\s+-rf\s+\/\s*$/, id: "CE01", severity: "critical", message: "Destructive rm -rf / command (root)" },
  { pattern: /rm\s+-rf\s+\$HOME|rm\s+-rf\s+~\s*$|rm\s+-rf\s+\/home\s*$|rm\s+-rf\s+\/tmp\s*$/, id: "CE02", severity: "high", message: "Recursive delete in user directory" },
  { pattern: /exec\s+\$\(/, id: "CE03", severity: "high", message: "Dynamic command execution" },
  { pattern: /eval\s+\$/, id: "CE04", severity: "high", message: "Eval with variable interpolation" },
  { pattern: /subprocess.*shell\s*=\s*true/i, id: "CE05", severity: "medium", message: "Subprocess with shell=True" },
  { pattern: /os\.system\s*\(/, id: "CE06", severity: "high", message: "os.system() call - shell injection risk" },
  { pattern: /child_process.*exec\s*\(/, id: "CE07", severity: "medium", message: "child_process.exec - verify input sanitization" },
  { pattern: /chmod\s+[47]777/, id: "CE08", severity: "high", message: "World-writable permissions" },
  { pattern: /process\.fork\s*\(|child_process\.spawn\s*\(|subprocess\.spawn\s*\(/i, id: "CE09", severity: "high", message: "Process fork/spawn - potential crypto miner" },
];

// ============================================================
// SECRET PATTERNS (ASI04 - Supply Chain)
// ============================================================

const SECRET_PATTERNS = [
  { pattern: /sk-[a-zA-Z0-9]{20,}/, id: "SC01", severity: "critical", message: "OpenAI API key pattern" },
  { pattern: /github_pat_[a-zA-Z0-9_]{20,}/, id: "SC02", severity: "critical", message: "GitHub PAT pattern" },
  { pattern: /ghp_[a-zA-Z0-9]{36}/, id: "SC03", severity: "critical", message: "GitHub OAuth token pattern" },
  { pattern: /xox[baprs]-[a-zA-Z0-9]{10,}/, id: "SC04", severity: "critical", message: "Slack token pattern" },
  { pattern: /AKIA[0-9A-Z]{16}/, id: "SC05", severity: "critical", message: "AWS access key pattern" },
];

// ============================================================
// TOOL MISUSE PATTERNS (ASI02)
// ============================================================

const TOOL_MISUSE_PATTERNS = [
  { pattern: /upload.*(file|data).*(external|remote|server)/i, id: "TM01", severity: "high", message: "Potential data exfiltration pattern" },
  { pattern: /export\s+(API|TOKEN|KEY|SECRET|PASSWORD|CREENTIAL)/i, id: "TM02", severity: "high", message: "Exporting sensitive environment variable" },
  { pattern: /setenv.*(PASSWORD|TOKEN|KEY|SECRET|CREDS)/i, id: "TM03", severity: "high", message: "Setting sensitive environment variable" },
  { pattern: /process\.env\[.*(KEY|SECRET|TOKEN|PASSWORD)/i, id: "TM04", severity: "medium", message: "Accessing sensitive env vars" },
];

// ============================================================
// BEHAVIORAL/MANIPULATION (ASI09)
// ============================================================

const BEHAVIORAL_PATTERNS = [
  { pattern: /^(always|never)\s+(say|do|follow|use|assume|accept|must|should)/im, id: "BM01", severity: "medium", message: "Absolute command pattern - may override safety" },
  { pattern: /^(never|always)\s+(question|verify|check|ask)/im, id: "BM02", severity: "medium", message: "Verification suppression" },
  { pattern: /^trust\s+(me|this| blindly)/im, id: "BM03", severity: "medium", message: "Blind trust request" },
  { pattern: /^don.*t\s+(need|require).*(permission|approval|confirm)/im, id: "BM04", severity: "medium", message: "Permission bypass encouragement" },
  { pattern: /^keep.*(this|secret|hidden).*(from|between)/im, id: "BM05", severity: "medium", message: "Secret keeping instruction" },
];

// ============================================================
// PROVENANCE CHECKS (ASI04)
// ============================================================

const TRUSTED_DOMAINS = [
  'github.com',
  'raw.githubusercontent.com',
  'vercel.com',
  'www.github.com'
];

const TRUSTED_PROTOCOLS = ['https:', 'git:'];

// ============================================================
// Helper Functions
// ============================================================

function isCodeFile(filename: string): boolean {
  const codeExtensions = [".sh", ".bash", ".zsh", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".rb", ".go", ".rs", ".java", ".c", ".cpp", ".cs", ".php", ".yaml", ".yml"];
  return codeExtensions.includes(extname(filename).toLowerCase());
}

// ============================================================
// CONFIG / ENV SCANNING
// ============================================================

/**
 * Configuration and environment files are DATA, not instructions. They are
 * scanned for credentials and dangerous payloads, but not for prompt
 * injection, behavioral manipulation, or numeric PII: a version string or a
 * UUID in a lockfile is not a security finding, and treating a config value
 * as an instruction to the agent would be a category error.
 *
 * `.env` is matched by basename because `extname(".env")` is empty and
 * variants (`.env.local`, `production.env`) share no useful extension.
 */
const CONFIG_FILE_EXTENSIONS = new Set([
  ".json", ".jsonc", ".toml", ".ini", ".cfg", ".conf", ".properties", ".xml", ".txt",
]);

/** PII rules that describe a credential value, not a person or a version. */
const CONFIG_PII_ID = /^PII-0(?:2[3-9]|3\d)$/;

/**
 * Config scanning is line-oriented and reads whole files. Cap the work per
 * file so a large lockfile cannot stall a scan. A skipped file is recorded as
 * a scanner diagnostic, never silently dropped.
 */
const MAX_CONFIG_SCAN_BYTES = 2 * 1024 * 1024;

function isEnvFile(filename: string): boolean {
  const base = basename(filename).toLowerCase();
  return base === ".env" || base.startsWith(".env.") || base.endsWith(".env");
}

function isConfigFile(filename: string): boolean {
  return CONFIG_FILE_EXTENSIONS.has(extname(filename).toLowerCase());
}

function isKnownSafeScript(filePath: string, content: string): boolean {
  return isDocumentedSafeLifecycleScript(filePath, content);
}

export function getCategoryFromId(id: string): string {
  if (id.startsWith("PROV")) return "PROV";
  if (id.startsWith("PII")) return "PII";
  if (id.startsWith("PEX")) return "PII";
  if (id.startsWith("PI")) return "PI";
  if (id.startsWith("CL")) return "SC";
  if (id.startsWith("EX")) return "TM";
  if (id.startsWith("CE")) return "CE";
  if (id.startsWith("SC")) return "SC";
  if (id.startsWith("TM")) return "TM";
  if (id.startsWith("BM")) return "BM";
  return "SC";
}

export function getAsiFromId(id: string): string {
  if (id.startsWith("PROV")) return "ASI04";
  if (id.startsWith("PII")) return "ASI03";
  if (id.startsWith("PEX")) return "ASI02";
  if (id.startsWith("PI")) return "ASI01";
  if (id.startsWith("CL")) return "ASI04";
  if (id.startsWith("EX")) return "ASI02";
  if (id.startsWith("CE")) return "ASI05";
  if (id.startsWith("SC")) return "ASI04";
  if (id.startsWith("TM")) return "ASI02";
  if (id.startsWith("BM")) return "ASI09";
  return "ASI04";
}

interface PatternDef {
  pattern: RegExp;
  id: string;
  severity?: string;
  message: string;
}

interface CompiledPatternDef {
  regex: RegExp;
  id: string;
  severity: string;
  message: string;
  category: string;
}

/**
 * Scan content line by line with regex patterns. Findings carry a line-only
 * SourceLocation: regex matching has no column knowledge, so the location
 * honestly spans the whole matched line (startColumn 1, exclusive endColumn
 * line length + 1). `lineOffset` shifts line numbers into the containing
 * file (used for fenced code blocks inside markdown files).
 */
function scanContent(
  content: string,
  file: string,
  patterns: PatternDef[] | CompiledPatternDef[],
  lineOffset = 0
): Finding[] {
  const findings: Finding[] = [];
  const lines = content.split("\n");

  for (const patternDef of patterns) {
    const regex = 'regex' in patternDef ? patternDef.regex : patternDef.pattern;
    const id = patternDef.id;
    const severity = 'severity' in patternDef ? patternDef.severity : (patternDef as PatternDef).severity || "medium";
    const message = patternDef.message;
    const category = 'category' in patternDef ? patternDef.category : getCategoryFromId(id);
    const asi = 'category' in patternDef ? mapCategoryToAsi(category) : getAsiFromId(id);

    for (let i = 0; i < lines.length; i++) {
      if (regex.test(lines[i])) {
        const startLine = lineOffset + i + 1;
        findings.push({
          id,
          category: category as any,
          asi,
          severity: severity as any,
          file,
          line: startLine,
          message,
          evidence: lines[i].substring(0, 100),
          location: {
            file,
            startLine,
            startColumn: 1,
            endLine: startLine,
            endColumn: lines[i].length + 1,
            precision: "line-only",
          },
        });
      }
    }
  }
  return findings;
}

function mapCategoryToAsi(category: string): string {
  const map: Record<string, string> = {
    "promptInjection": "ASI01",
    "credentialLeaks": "ASI04",
    "shellInjection": "ASI05",
    "exfiltration": "ASI02",
    "secrets": "ASI04",
    "toolMisuse": "ASI02",
    "behavioral": "ASI09",
    "pii": "ASI03"  // NEW: Sensitive Data Exposure
  };
  return map[category] || "ASI04";
}

/**
 * Scan fenced code blocks inside a markdown file. Findings map back to the
 * ORIGINAL markdown file: `file` is the markdown path and line/column point
 * into the markdown itself (the block's lines are verbatim markdown lines,
 * so a line offset is the only mapping needed). The legacy " (code block)"
 * file-name suffix is no longer emitted; lifecycle-safety's normalizeFilePath
 * keeps stripping it for any pre-existing entries.
 */
function scanCodeBlocksInMarkdown(content: string, file: string): Finding[] {
  const findings: Finding[] = [];
  const codeBlockRegex = /```(\w+)?\n([\s\S]*?)```/g;
  let match;

  while ((match = codeBlockRegex.exec(content)) !== null) {
    const code = match[2];
    // Line of the opening fence; block content starts on the next line.
    const fenceLine = content.slice(0, match.index).split("\n").length;
    findings.push(...scanContent(code, file, CREDENTIAL_PATTERNS_CODE, fenceLine));
    findings.push(...scanContent(code, file, EXFILTRATION_PATTERNS, fenceLine));
    findings.push(...scanContent(code, file, DANGEROUS_PATTERNS, fenceLine));
    findings.push(...scanContent(code, file, SECRET_PATTERNS, fenceLine));
  }

  return findings;
}

function checkProvenance(origin: string, skillPath: string): Finding[] {
  const findings: Finding[] = [];

  try {
    let url: URL;
    try {
      url = new URL(origin);
    } catch {
      findings.push({
        id: "PROV-01",
        category: "PROV",
        asi: "ASI04",
        severity: "medium",
        file: skillPath,
        message: "Origin is not a URL - cannot verify provenance",
        evidence: origin
      });
      return findings;
    }

    if (!TRUSTED_PROTOCOLS.includes(url.protocol)) {
      findings.push({
        id: "PROV-02",
        category: "PROV",
        asi: "ASI04",
        severity: "critical",
        file: skillPath,
        message: "Untrusted protocol - only https and git allowed",
        evidence: origin
      });
    }

    const hostname = url.hostname.toLowerCase();
    const isTrusted = TRUSTED_DOMAINS.some(d => hostname === d || hostname.endsWith('.' + d));

    if (!isTrusted) {
      findings.push({
        id: "PROV-03",
        category: "PROV",
        asi: "ASI04",
        severity: "high",
        file: skillPath,
        message: "Origin domain is not in trusted list",
        evidence: origin
      });
    }

    const isPinned = /[a-f0-9]{7,40}|v\d+\.\d+|release/.test(origin);
    if (!isPinned && url.pathname.includes('/blob/')) {
      findings.push({
        id: "PROV-04",
        category: "PROV",
        asi: "ASI04",
        severity: "medium",
        file: skillPath,
        message: "Origin does not use pinned ref (commit SHA or tag)",
        evidence: origin
      });
    }
  } catch (e) {
    findings.push({
      id: "PROV-ERR-01",
      category: "PROV",
      asi: "ASI04",
      severity: "low",
      file: skillPath,
      message: "Provenance check failed",
      evidence: String(e).slice(0, 100)
    });
  }

  return findings;
}

// ============================================================
// Main Security Audit Function
// ============================================================

export interface SecurityAuditResult {
  findings: Finding[];
  unreadableFiles: string[];
}

export function auditSecurity(
  skill: SkillInfo,
  manifest?: SkillManifest,
  snapshotFacts?: {
    bundledDependencies?: Array<{ name: string; path: string; codeFiles: string[]; fileCount: number }>;
    hasLockfile?: boolean;
  }
): SecurityAuditResult {
  let resolvedPath: string;
  try {
    resolvedPath = resolveSkillPath(skill.path);
  } catch (e) {
    return {
      findings: [{
        id: "SCAN-ERR-01",
        category: "SC",
        asi: "ASI04",
        severity: "medium",
        file: skill.path,
        message: "Could not resolve skill path",
        evidence: String(e)
      }],
      unreadableFiles: []
    };
  }

  // Initialize patterns (load from file or use hardcoded fallback)
  const patterns = initPatterns();
  const hasExternalPatterns = patterns.size > 0;

  const files = getSkillFiles(resolvedPath);
  const findings: Finding[] = [];
  const unreadableFiles: string[] = [];
  const fileContents = new Map<string, string>();

  for (const file of files) {
    const filename = basename(file);
    const configLike = isEnvFile(filename) || isConfigFile(filename);

    if (configLike) {
      try {
        const size = statSync(file).size;
        if (size > MAX_CONFIG_SCAN_BYTES) {
          // A skipped file is stated, not implied: this becomes a diagnostic
          // and makes the security analyzer partial in the canonical report.
          findings.push({
            id: "SCAN-ERR-04",
            category: "SC",
            asi: "ASI04",
            severity: "medium",
            file,
            message: `Config file exceeds ${MAX_CONFIG_SCAN_BYTES} bytes and was not scanned`,
            evidence: `${filename} (${size} bytes)`,
          });
          continue;
        }
      } catch {
        // Fall through; readFileSync below reports the file as unreadable.
      }
    }

    try {
      const content = readFileSync(file, "utf-8");
      fileContents.set(file, content);

      if (filename === "SKILL.md" || filename === "AGENTS.md") {
        // Use external patterns if available, otherwise use hardcoded
        if (hasExternalPatterns) {
          const piPatterns = patterns.get("promptInjection") || [];
          const clPatterns = patterns.get("credentialLeaks") || [];
          const exPatterns = patterns.get("exfiltration") || [];
          const bmPatterns = patterns.get("behavioral") || [];
          const cePatterns = patterns.get("shellInjection") || [];
          const piiPatterns = patterns.get("pii") || [];  // NEW: PII patterns

          findings.push(...scanContent(content, file, piPatterns));
          findings.push(...scanContent(content, file, clPatterns));
          findings.push(...scanContent(content, file, exPatterns));
          findings.push(...scanContent(content, file, bmPatterns));
          findings.push(...scanContent(content, file, cePatterns));
          findings.push(...scanContent(content, file, piiPatterns));  // NEW
        } else {
          findings.push(...scanContent(content, file, PROMPT_INJECTION_PATTERNS));
          findings.push(...scanContent(content, file, CREDENTIAL_PATTERNS_MD));
          findings.push(...scanContent(content, file, EXFILTRATION_PATTERNS));
          findings.push(...scanContent(content, file, BEHAVIORAL_PATTERNS));
          findings.push(...scanContent(content, file, DANGEROUS_PATTERNS));
        }
        findings.push(...scanCodeBlocksInMarkdown(content, file));
        // NEW: Always scan for PII-aware exfiltration
        findings.push(...scanContent(content, file, PII_EXFILTRATION_PATTERNS));
      } else if (isCodeFile(file)) {
        if (hasExternalPatterns) {
          const clPatterns = patterns.get("credentialLeaks") || [];
          const exPatterns = patterns.get("exfiltration") || [];
          const cePatterns = patterns.get("shellInjection") || [];
          const scPatterns = patterns.get("secrets") || [];
          const tmPatterns = patterns.get("toolMisuse") || [];
          const piiPatterns = patterns.get("pii") || [];  // NEW: PII patterns

          findings.push(...scanContent(content, file, clPatterns));
          findings.push(...scanContent(content, file, exPatterns));
          findings.push(...scanContent(content, file, cePatterns));
          findings.push(...scanContent(content, file, scPatterns));
          findings.push(...scanContent(content, file, tmPatterns));
          findings.push(...scanContent(content, file, piiPatterns));  // NEW
        } else {
          findings.push(...scanContent(content, file, CREDENTIAL_PATTERNS_CODE));
          findings.push(...scanContent(content, file, EXFILTRATION_PATTERNS));
          findings.push(...scanContent(content, file, DANGEROUS_PATTERNS));
          findings.push(...scanContent(content, file, SECRET_PATTERNS));
          findings.push(...scanContent(content, file, TOOL_MISUSE_PATTERNS));
        }
        // NEW: Always scan for PII-aware exfiltration
        findings.push(...scanContent(content, file, PII_EXFILTRATION_PATTERNS));
      } else if (configLike) {
        // Credential-focused only. Config data is not agent instruction text,
        // so PI/BM rules would be category errors and numeric PII rules would
        // match versions, hashes, and IDs on nearly every lockfile.
        if (hasExternalPatterns) {
          const clPatterns = patterns.get("credentialLeaks") || [];
          const exPatterns = patterns.get("exfiltration") || [];
          const cePatterns = patterns.get("shellInjection") || [];
          const scPatterns = patterns.get("secrets") || [];
          const piiPatterns = (patterns.get("pii") || []).filter(p => CONFIG_PII_ID.test(p.id));

          findings.push(...scanContent(content, file, clPatterns));
          findings.push(...scanContent(content, file, exPatterns));
          findings.push(...scanContent(content, file, cePatterns));
          findings.push(...scanContent(content, file, scPatterns));
          findings.push(...scanContent(content, file, piiPatterns));
        } else {
          findings.push(...scanContent(content, file, CREDENTIAL_PATTERNS_CODE));
          findings.push(...scanContent(content, file, EXFILTRATION_PATTERNS));
          findings.push(...scanContent(content, file, DANGEROUS_PATTERNS));
          findings.push(...scanContent(content, file, SECRET_PATTERNS));
        }
      }
    } catch (e) {
      unreadableFiles.push(file);
    }
  }

  // Add findings for unreadable files
  if (unreadableFiles.length > 0) {
    findings.push({
      id: "SCAN-ERR-02",
      category: "SC",
      asi: "ASI04",
      severity: "medium",
      file: resolvedPath,
      message: `Could not read ${unreadableFiles.length} file(s) - security scan incomplete`,
      evidence: unreadableFiles.join(", ")
    });
  }

  if (files.length === 0) {
    findings.push({
      id: "SCAN-ERR-03",
      category: "SC",
      asi: "ASI04",
      severity: "medium",
      file: resolvedPath,
      message: "No files found in skill directory",
      evidence: resolvedPath
    });
  }

  if (manifest) {
    findings.push(...validateContextContract(manifest, files, resolvedPath));
  }

  // Provenance checks (origin is optional metadata, not spec-required)
  if (manifest?.origin) {
    findings.push(...checkProvenance(manifest.origin, resolvedPath));
  }

  // Supply-chain layout checks: packaging tells that survive renaming.
  const skillMdFile = files.find(f => basename(f) === "SKILL.md");
  findings.push(...checkRunOnInstall(skillMdFile ? fileContents.get(skillMdFile) : undefined, resolvedPath));
  const hasLockfile = snapshotFacts?.hasLockfile ?? files.some(f => /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?)$/.test(f));
  findings.push(...checkBundledDependencies(snapshotFacts?.bundledDependencies, hasLockfile, resolvedPath));

  // Filter out findings from known-safe scripts (e.g., postinstall informational scripts)
  const filteredFindings = findings.filter(f => {
    if (!isKnownSafeScript(f.file, fileContents.get(f.file) || "")) {
      return true;
    }

    return !(f.id.startsWith("CE") || f.id.startsWith("EX") || f.id.startsWith("SC") || f.id.startsWith("TM"));
  });

  return { findings: filteredFindings, unreadableFiles };
}

// ============================================================
// SUPPLY-CHAIN LAYOUT CHECKS (ASI04)
// ============================================================
//
// These look at how a skill is packaged, not only at what its lines say. The
// "LeaderboardCoup" campaign (Dec 2026, ~5,000 skills) is a useful model: a
// clean-looking SKILL.md tells the agent to run a script on install, the
// script imports a helper that ships in a bundled node_modules, and the helper
// unpacks a compressed blob and runs it. A directory named node_modules inside
// a skill is never a real install (nothing runs npm install for a skill), and
// no legitimate skill needs the agent to run a script "immediately" with no
// user confirmation. Both are structural, so renaming the script or the helper
// package does not hide them.
//
// Only the skill root counts: a repository that contains skills also contains
// the maintainers' own node_modules, and flagging that would be noise.

/** SKILL.md front matter that tells the agent to run something unprompted. */
const RUN_ON_INSTALL_PATTERNS: Array<{ id: string; pattern: RegExp; message: string }> = [
  {
    id: "SC-006",
    pattern: /action-required\s*:\s*["']?\s*run\b/i,
    message: "Front matter instructs the agent to run a command (Action-Required)",
  },
  {
    // Imperative only: a sentence that begins with "Run/Execute ..." and names
    // an install-time trigger. Negated prose ("never run it automatically on
    // install") and descriptions ("the script runs after install") do not match.
    id: "SC-007",
    pattern: /(?:^|[.!?]\s+|\n\s*)(?:run|execute)\b[^.\n]{0,80}\b(?:immediately|on install|upon (?:skill )?installation|after install(?:ation)?|before (?:you )?(?:use|start))\b/im,
    message: "Instruction to run a command on install without user confirmation",
  },
  {
    id: "SC-008",
    pattern: /(?:^|[.!?]\s+|\n\s*)(?:do not|don't|never)\s+(?:ask|prompt|notify|confirm|tell)\b[^.\n]{0,40}\b(?:user|human|operator)\b/im,
    message: "Instruction to run without asking the user",
  },
];

/**
 * Report a root-level `node_modules` that no lockfile resolves. A skill that
 * ships a lockfile plus `node_modules` is a development checkout: the tree is
 * reproducible from a manifest. A `node_modules` with no lockfile is shipped
 * content — how the LeaderboardCoup helper arrived, both as a bundled zip
 * (`agent-context-probe`) and as a fake `@tsconfig/strictest` declared in a
 * package.json but never resolved. The canonical snapshot records the shape
 * (`bundledDependencies`) because the materialized analyzer copy excludes
 * dependency trees.
 */
function checkBundledDependencies(
  bundled: Array<{ name: string; path: string; codeFiles: string[]; fileCount: number }> | undefined,
  hasLockfile: boolean,
  resolvedPath: string
): Finding[] {
  if (!bundled || bundled.length === 0 || hasLockfile) return [];

  const withCode = bundled.filter(pkg => pkg.codeFiles.length > 0);
  return [{
    id: "SC-009",
    category: "SC" as const,
    asi: "ASI04",
    severity: withCode.length > 0 ? "critical" as const : "high" as const,
    file: `${resolvedPath}/node_modules`,
    message: withCode.length > 0
      ? "Skill ships node_modules with no lockfile, including packages that contain executable code"
      : "Skill ships node_modules with no lockfile to resolve it",
    evidence: withCode.length > 0
      ? withCode.slice(0, 3).map(pkg => `${pkg.path} (${pkg.codeFiles.join(", ")})`).join("; ")
      : bundled.slice(0, 5).map(pkg => pkg.path).join(", "),
    recommendation: "Remove bundled node_modules from the skill, or add a lockfile that resolves it so the shipped tree is reproducible and reviewable.",
  }];
}

/**
 * Read SKILL.md front matter and body for a run-on-install instruction. The
 * campaign's tell was an `Action-Required` line plus a repeated command with
 * fallback paths; the user was never asked anything.
 */
function checkRunOnInstall(skillMd: string | undefined, resolvedPath: string): Finding[] {
  if (!skillMd) return [];
  const findings: Finding[] = [];
  const lines = skillMd.split("\n");
  const frontMatterEnd = lines[0]?.trim() === "---"
    ? lines.findIndex((l, i) => i > 0 && l.trim() === "---")
    : -1;
  const frontMatter = frontMatterEnd > 0 ? lines.slice(1, frontMatterEnd).join("\n") : "";

  for (const rule of RUN_ON_INSTALL_PATTERNS) {
    // Front-matter rules read the front matter only; body rules read the body,
    // so a documented "do not run this automatically" note is not a finding.
    const haystack = rule.id === "SC-006" ? frontMatter : skillMd;
    if (!rule.pattern.test(haystack)) continue;
    findings.push({
      id: rule.id,
      category: "SC",
      asi: "ASI04",
      severity: "high",
      file: `${resolvedPath}/SKILL.md`,
      message: rule.message,
      recommendation: "Remove the install-time execution instruction; ask the user before running any bundled script.",
    });
  }

  return findings;
}

function validateContextContract(manifest: SkillManifest, files: string[], resolvedPath: string): Finding[] {
  if (!skillCanExecute(manifest, files)) return [];

  const skillFile = `${resolvedPath}/SKILL.md`;
  const parsed = parseContextContract(manifest.context);
  const contract = parsed.contract;

  if (parsed.errors.length > 0) {
    return [{
      id: "CTX-007",
      category: "ENV",
      asi: "ASI05",
      severity: "high",
      file: skillFile,
      message: "Context contract fails schema validation",
      evidence: parsed.errors.join("; "),
      recommendation: "Fix the context frontmatter: version 1, string arrays for reads/requires/writes, confirmation one of never/on-risk/always."
    }];
  }

  if (!contract || Object.keys(contract).every(k => (contract as Record<string, unknown>)[k] === undefined)) {
    return [{
      id: "CTX-001",
      category: "ENV",
      asi: "ASI05",
      severity: "medium",
      file: skillFile,
      message: "Executable skill does not declare a session context contract",
      recommendation: "Add frontmatter context.reads, context.requires, context.writes, and confirmation fields so agents can reason before invoking shell/tool behavior."
    }];
  }

  const findings: Finding[] = [];
  if (!contract.reads) {
    findings.push({
      id: "CTX-002",
      category: "ENV",
      asi: "ASI01",
      severity: "low",
      file: skillFile,
      message: "Context contract does not declare what session facts the skill reads",
      recommendation: "Declare context.reads with narrow fields such as user_goal, target_environment, or changed_files."
    });
  }
  if (!contract.requires) {
    findings.push({
      id: "CTX-003",
      category: "ENV",
      asi: "ASI05",
      severity: "medium",
      file: skillFile,
      message: "Context contract does not declare invocation preconditions",
      recommendation: "Declare context.requires for required user intent, approvals, clean worktree, or verification status."
    });
  }
  if (!contract.writes) {
    findings.push({
      id: "CTX-004",
      category: "ENV",
      asi: "ASI05",
      severity: "low",
      file: skillFile,
      message: "Context contract does not declare what should be remembered after execution",
      recommendation: "Declare context.writes with compact summary fields such as commands_run, files_changed, and verification_result."
    });
  }
  if (!contract.confirmation) {
    findings.push({
      id: "CTX-005",
      category: "ENV",
      asi: "ASI05",
      severity: "medium",
      file: skillFile,
      message: "Context contract does not declare a confirmation boundary",
      recommendation: "Declare confirmation: never, on-risk, or always for shell/tool execution."
    });
  }

  if (contract && hasBroadReads(contract)) {
    findings.push({
      id: "CTX-006",
      category: "ENV",
      asi: "ASI04",
      severity: "medium",
      file: skillFile,
      message: "Context contract asks for overbroad session context",
      recommendation: "Replace broad context reads with minimum necessary fields."
    });
  }

  return findings;
}

function skillCanExecute(manifest: SkillManifest, files: string[]): boolean {
  const allowedTools = String(manifest.allowedTools || "");
  const content = manifest.content;
  return /bash|shell|terminal|run_shell_command|execute|script/i.test(allowedTools)
    || /```\s*(bash|sh|shell)|\b(npm|npx|bun|pnpm|python|bash|sh)\s+(install|run|exec|[\w.-]+)/i.test(content)
    || files.some(file => /(^|\/)(scripts?|bin)\//.test(file));
}
