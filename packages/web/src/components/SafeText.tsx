import { sanitizeDisplayText } from "../lib/sanitize.js";

interface SafeTextProps {
  value: string;
  preserveNewlines?: boolean;
  maxLength?: number;
  className?: string;
  title?: string;
}

/**
 * Renders untrusted protocol/upstream text through sanitizeDisplayText() so ANSI
 * control escapes, BiDi overrides, Hangul fillers, and zero-width characters are
 * visibly escaped as plain React text nodes.
 */
export function SafeText({
  value,
  preserveNewlines = false,
  maxLength = 2048,
  className,
  title,
}: SafeTextProps) {
  const { text } = sanitizeDisplayText(value, { preserveNewlines, maxLength });
  if (!className && !title) {
    return <>{text}</>;
  }
  return (
    <span className={className} title={title ? sanitizeDisplayText(title, { preserveNewlines: false }).text : undefined}>
      {text}
    </span>
  );
}
