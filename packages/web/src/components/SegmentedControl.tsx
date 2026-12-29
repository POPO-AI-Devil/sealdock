import { useEffect, useRef, useState } from "react";
import type { KeyboardEvent } from "react";

export interface SegmentedOption<T extends string> {
  value: T;
  label: string;
  tone?: "allow" | "ask" | "deny";
  disabled?: boolean;
}

export interface SegmentedControlProps<T extends string> {
  ariaLabel: string;
  value: T;
  options: Array<SegmentedOption<T>>;
  onChange: (value: T) => void;
  /**
   * "automatic" (default): Arrow keys move focus and immediately activate selection (suitable for view filters).
   * "manual": Arrow keys move focus & roving tabIndex without calling onChange; Space/Enter commits the choice
   * (recommended by WAI-ARIA APG for consequential policy changes).
   */
  activation?: "automatic" | "manual";
}

export interface SegmentedKeyAction<T extends string> {
  nextFocusIndex: number | null;
  commitValue: T | null;
  preventDefault: boolean;
}

/**
 * Pure keyboard navigation state reducer for WAI-ARIA radiogroup (testable directly in Node).
 */
export function resolveSegmentedKeyAction<T extends string>(params: {
  key: string;
  isComposing: boolean;
  keyCode: number;
  currentIndex: number;
  options: Array<SegmentedOption<T>>;
  activation: "automatic" | "manual";
}): SegmentedKeyAction<T> {
  const { key, isComposing, keyCode, currentIndex, options, activation } = params;
  if (isComposing || keyCode === 229) {
    return { nextFocusIndex: null, commitValue: null, preventDefault: false };
  }

  const len = options.length;
  if (len === 0) {
    return { nextFocusIndex: null, commitValue: null, preventDefault: false };
  }

  const findNext = (start: number, step: 1 | -1): number => {
    if (activation === "manual") {
      // Clamp at ends in manual mode so browsing from Deny never wraps into Allow
      let cursor = start + step;
      while (cursor >= 0 && cursor < len) {
        if (!options[cursor]?.disabled) {
          return cursor;
        }
        cursor += step;
      }
      return start;
    }

    for (let i = 1; i <= len; i++) {
      const idx = (start + step * i + len) % len;
      if (!options[idx]?.disabled) {
        return idx;
      }
    }
    return start;
  };

  if (key === "ArrowRight" || key === "ArrowDown") {
    const nextIdx = findNext(currentIndex, 1);
    const opt = options[nextIdx];
    return {
      nextFocusIndex: nextIdx,
      commitValue:
        activation === "automatic" && opt && !opt.disabled ? opt.value : null,
      preventDefault: true,
    };
  }

  if (key === "ArrowLeft" || key === "ArrowUp") {
    const nextIdx = findNext(currentIndex, -1);
    const opt = options[nextIdx];
    return {
      nextFocusIndex: nextIdx,
      commitValue:
        activation === "automatic" && opt && !opt.disabled ? opt.value : null,
      preventDefault: true,
    };
  }

  if (key === "Home") {
    const first = options.findIndex((o) => !o.disabled);
    if (first >= 0) {
      return {
        nextFocusIndex: first,
        commitValue:
          activation === "automatic" ? options[first]!.value : null,
        preventDefault: true,
      };
    }
    return { nextFocusIndex: null, commitValue: null, preventDefault: true };
  }

  if (key === "End") {
    for (let i = len - 1; i >= 0; i--) {
      if (!options[i]?.disabled) {
        return {
          nextFocusIndex: i,
          commitValue: activation === "automatic" ? options[i]!.value : null,
          preventDefault: true,
        };
      }
    }
    return { nextFocusIndex: null, commitValue: null, preventDefault: true };
  }

  if (key === " " || key === "Enter") {
    const current = options[currentIndex];
    if (!current || current.disabled) {
      return { nextFocusIndex: null, commitValue: null, preventDefault: true };
    }
    return {
      nextFocusIndex: currentIndex,
      commitValue: current.value,
      preventDefault: true,
    };
  }

  return { nextFocusIndex: null, commitValue: null, preventDefault: false };
}

/**
 * Accessible WAI-ARIA radiogroup implementing roving tabIndex, IME composition guard,
 * and automatic or manual activation without losing focus on aria-disabled items.
 */
export function SegmentedControl<T extends string>({
  ariaLabel,
  value,
  options,
  onChange,
  activation = "automatic",
}: SegmentedControlProps<T>) {
  const btnRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const selectedIndex = options.findIndex((opt) => opt.value === value);
  const firstEnabledIndex = options.findIndex((opt) => !opt.disabled);
  const fallbackIndex =
    selectedIndex >= 0 ? selectedIndex : Math.max(0, firstEnabledIndex);

  const [rovingIndex, setRovingIndex] = useState<number>(fallbackIndex);

  useEffect(() => {
    if (selectedIndex >= 0) {
      setRovingIndex(selectedIndex);
    }
  }, [selectedIndex]);

  const activeTabIndex =
    rovingIndex >= 0 && rovingIndex < options.length
      ? rovingIndex
      : fallbackIndex;

  const handleKeyDown = (e: KeyboardEvent<HTMLButtonElement>, idx: number) => {
    const action = resolveSegmentedKeyAction({
      key: e.key,
      isComposing: e.nativeEvent.isComposing,
      keyCode: e.keyCode,
      currentIndex: idx,
      options,
      activation,
    });

    if (action.preventDefault) {
      e.preventDefault();
    }
    if (action.nextFocusIndex !== null) {
      setRovingIndex(action.nextFocusIndex);
      btnRefs.current[action.nextFocusIndex]?.focus();
    }
    if (action.commitValue !== null && action.commitValue !== value) {
      onChange(action.commitValue);
    }
  };

  return (
    <div
      className="sd-seg"
      role="radiogroup"
      aria-label={ariaLabel}
      data-activation={activation}
    >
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
            onFocus={() => setRovingIndex(idx)}
            onKeyDown={(e) => handleKeyDown(e, idx)}
            onClick={() => {
              if (!opt.disabled) {
                setRovingIndex(idx);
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
