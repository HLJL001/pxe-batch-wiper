import { useEffect, useId, useRef, useState } from "react";

interface InfoTipProps {
  label: string;
  content: string;
}

/**
 * Rule 8 + Rule 6: Compact tap/click-triggered (i) information popover.
 * Stores rule explanations & scope notes off the main canvas; never hover-only.
 */
export function InfoTip({ label, content }: InfoTipProps) {
  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLSpanElement | null>(null);
  const popId = useId();

  useEffect(() => {
    if (!open) return;
    const onDocClick = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", onDocClick);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDocClick);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  return (
    <span className="info-tip-wrap" ref={wrapRef}>
      <button
        type="button"
        className="info-tip-btn"
        aria-label={label}
        aria-expanded={open}
        aria-controls={popId}
        onClick={() => setOpen((v) => !v)}
      >
        i
      </button>
      {open ? (
        <div id={popId} role="region" aria-label={label} className="info-tip-popover">
          <div className="info-tip-head">
            <strong>{label}</strong>
            <button
              type="button"
              className="info-tip-close"
              aria-label="关闭说明"
              onClick={() => setOpen(false)}
            >
              ×
            </button>
          </div>
          <p>{content}</p>
        </div>
      ) : null}
    </span>
  );
}
