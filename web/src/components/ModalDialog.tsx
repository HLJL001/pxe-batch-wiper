import { useEffect, useId, useRef, type ReactNode } from "react";

interface ModalDialogProps {
  open: boolean;
  title: string;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
}

/**
 * Accessible native <dialog> modal following Modern Web Guidance:
 * - Uses showModal() for native top-layer, inert background, focus containment, and Esc dismissal
 * - Does not add redundant role="dialog" or aria-modal
 * - Uses a level-1 heading referenced by aria-labelledby
 */
export function ModalDialog({ open, title, onClose, children, footer }: ModalDialogProps) {
  const ref = useRef<HTMLDialogElement | null>(null);
  const titleId = useId();

  useEffect(() => {
    const dlg = ref.current;
    if (!dlg) return;
    if (open && !dlg.open) {
      dlg.showModal();
    } else if (!open && dlg.open) {
      dlg.close();
    }
  }, [open]);

  return (
    <dialog
      ref={ref}
      className="app-dialog"
      aria-labelledby={titleId}
      onClose={() => {
        if (ref.current) ref.current.returnValue = "";
        onClose();
      }}
    >
      <div className="dialog-header">
        <h1 id={titleId}>{title}</h1>
        <button type="button" className="btn" onClick={onClose} aria-label="关闭对话框">
          关闭
        </button>
      </div>
      <div className="dialog-body">{children}</div>
      {footer ? <div className="dialog-footer">{footer}</div> : null}
    </dialog>
  );
}
