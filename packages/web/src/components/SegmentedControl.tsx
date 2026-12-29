import { useRef } from "react";
import type { KeyboardEvent } from "react";

export interface SegmentedOption<T extends string> {
  value: T;
  label: string;
  tone?: "allow" | "ask" | "deny";
  disabled?: boolean;
}

interface SegmentedControlProps<T extends string> {
  ariaLabel: string;
  value: T;
  options: Array<SegmentedOption<T>>;
  onChange: (value: T) => void;
}

/**
 * Accessible WAI-ARIA radiogroup implementing roving tabIndex and arrow/Home/End
 * keyboard navigation without losing focus on aria-disabled items.
 */
export function SegmentedControl<T extends string>({
  ariaLabel,
  value,
  options,
  onChange,
}: SegmentedControlProps<T>) {
  const btnRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const selectedIndex = options.findIndex((opt) => opt.value === value);
  const firstEnabledIndex = options.findIndex((opt) => !opt.disabled);
  const activeTabIndex =
    selectedIndex >= 0 ? selectedIndex : Math.max(0, firstEnabledIndex);

  const findNextEnabledIndex = (start: number, step: 1 | -1): number => {
    const len = options.length;
    for (let i = 1; i <= len; i++) {
      const idx = (start + step * i + len) % len;
      if (!options[idx]?.disabled) {
        return idx;
      }
    }
    return start;
  };

  const focusAndSelect = (targetIndex: number) => {
    const opt = options[targetIndex];
    if (!opt || opt.disabled) return;
    btnRefs.current[targetIndex]?.focus();
    onChange(opt.value);
  };

  const handleKeyDown = (e: KeyboardEvent<HTMLButtonElement>, idx: number) => {
    if (e.key === "ArrowRight" || e.key === "ArrowDown") {
      e.preventDefault();
      focusAndSelect(findNextEnabledIndex(idx, 1));
    } else if (e.key === "ArrowLeft" || e.key === "ArrowUp") {
      e.preventDefault();
      focusAndSelect(findNextEnabledIndex(idx, -1));
    } else if (e.key === "Home") {
      e.preventDefault();
      const first = options.findIndex((o) => !o.disabled);
      if (first >= 0) focusAndSelect(first);
    } else if (e.key === "End") {
      e.preventDefault();
      for (let i = options.length - 1; i >= 0; i--) {
        if (!options[i]?.disabled) {
          focusAndSelect(i);
          break;
        }
      }
    } else if (e.key === " " || e.key === "Enter") {
      const current = options[idx];
      if (current?.disabled) {
        e.preventDefault();
      }
    }
  };

  return (
    <div className="sd-seg" role="radiogroup" aria-label={ariaLabel}>
      {options.map((opt, idx) => {
        const checked = opt.value === value;
        const toneClass = opt.tone ? `sd-seg-btn-${opt.tone}` : "";
        return (
          <button
            key={opt.value}
            ref={(el) => {
              btnRefs.current[idx] = el;
            }}
            type="button"
            role="radio"
            aria-checked={checked}
            aria-disabled={opt.disabled ? "true" : undefined}
            tabIndex={idx === activeTabIndex ? 0 : -1}
            className={`sd-seg-btn ${toneClass}`}
            onKeyDown={(e) => handleKeyDown(e, idx)}
            onClick={() => {
              if (!opt.disabled) {
                onChange(opt.value);
              }
            }}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}
