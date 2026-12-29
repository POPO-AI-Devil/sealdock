import { useEffect, useId, useRef, useState } from "react";
import type { ReactNode } from "react";

interface ConfirmDialogProps {
  open: boolean;
  title: string;
  description: string;
  confirmLabel: string;
  cancelLabel?: string;
  confirmTone?: "danger" | "primary";
  requireCheckboxLabel?: string;
  busy?: boolean;
  errorMessage?: string | null;
  children?: ReactNode;
  onConfirm: () => void | Promise<void>;
  onCancel: () => void;
}

/**
 * Accessible opaque confirmation dialog backed by native HTML `<dialog>` +
 * `showModal()` for built-in top-layer focus trapping, Escape key handling,
 * and automatic focus restoration to the invoking control on close.
 */
export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel,
  cancelLabel = "取消",
  confirmTone = "danger",
  requireCheckboxLabel,
  busy = false,
  errorMessage = null,
  children,
  onConfirm,
  onCancel,
}: ConfirmDialogProps) {
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const triggerRef = useRef<HTMLElement | null>(null);
  const [checked, setChecked] = useState(false);
  const titleId = useId();
  const checkboxId = useId();

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;

    if (open) {
      setChecked(false);
      triggerRef.current =
        document.activeElement instanceof HTMLElement
          ? document.activeElement
          : null;
      if (!dialog.open) {
        if (typeof dialog.showModal === "function") {
          dialog.showModal();
        } else {
          dialog.setAttribute("open", "");
        }
      }
    } else if (dialog.open) {
      if (typeof dialog.close === "function") {
        dialog.close();
      } else {
        dialog.removeAttribute("open");
      }
      triggerRef.current?.focus();
    }
  }, [open]);

  if (!open) {
    return null;
  }

  const confirmDisabled = busy || (Boolean(requireCheckboxLabel) && !checked);

  return (
    <dialog
      ref={dialogRef}
      className="sd-dialog"
      aria-labelledby={titleId}
      onCancel={(e) => {
        e.preventDefault();
        if (!busy) onCancel();
      }}
    >
      <div className="sd-modal-surface flex flex-col gap-3">
        <h3
          id={titleId}
          className="m-0 text-base font-semibold text-[var(--sd-text)]"
        >
          {title}
        </h3>
        <p className="m-0 text-xs leading-relaxed text-[var(--sd-text-2)]">
          {description}
        </p>

        {children}

        {requireCheckboxLabel && (
          <label
            htmlFor={checkboxId}
            className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-[var(--sd-border)] bg-[var(--sd-grouped)] p-3 text-xs text-[var(--sd-text)]"
          >
            <input
              id={checkboxId}
              type="checkbox"
              className="mt-0.5 h-4 w-4 shrink-0 accent-[var(--sd-primary)]"
              checked={checked}
              onChange={(e) => setChecked(e.target.checked)}
            />
            <span>{requireCheckboxLabel}</span>
          </label>
        )}

        {errorMessage && (
          <div className="sd-alert-danger text-xs" role="alert">
            {errorMessage}
          </div>
        )}

        <div className="mt-1 flex flex-wrap justify-end gap-2">
          <button
            type="button"
            className="sd-btn sd-btn-surface"
            disabled={busy}
            onClick={onCancel}
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            className={`sd-btn ${
              confirmTone === "danger" ? "sd-btn-danger" : "sd-btn-primary"
            }`}
            disabled={confirmDisabled}
            onClick={() => void onConfirm()}
          >
            {busy ? "处理中…" : confirmLabel}
          </button>
        </div>
      </div>
    </dialog>
  );
}
