import { UploadCloud } from "lucide-react";
import { useRef, useState } from "react";
import { cn, formatBytes } from "@/lib/utils";

const ACCEPT = ".pdf,.apk,.exe,.txt,.docx,.zip,.eml";

export function FileDropzone({
  onFile,
  maxMb,
  disabled,
  compact,
}: {
  onFile: (f: File) => void;
  maxMb: number;
  disabled?: boolean;
  compact?: boolean;
}) {
  const input = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);
  const [picked, setPicked] = useState<File | null>(null);

  const handle = (files: FileList | null) => {
    const f = files?.[0];
    if (!f) return;
    setPicked(f);
    onFile(f);
  };

  return (
    <div
      onDragOver={(e) => {
        e.preventDefault();
        if (!disabled) setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => {
        e.preventDefault();
        setOver(false);
        if (!disabled) handle(e.dataTransfer.files);
      }}
      className={cn(
        "group relative flex flex-col items-center justify-center rounded-[3px] border border-dashed text-center transition-colors",
        compact ? "gap-3 px-6 py-8" : "gap-3 px-6",
        !compact && "h-[210px]",
        over ? "border-accent bg-accent-soft" : "border-line-strong bg-surface-2/60 hover:border-accent/60",
        disabled && "opacity-60",
      )}
    >
      {!compact && <UploadCloud className="hidden size-7 text-accent" aria-hidden />}
      <div>
        <p className="text-[17px] font-medium text-ink">Drag &amp; drop a file here, or click to browse</p>
        <p className="mt-1 text-[14px] text-ink-3">PDF, APK, EXE, TXT, DOCX, ZIP, EML (up to {maxMb} MB)</p>
      </div>
      <button type="button" disabled={disabled} onClick={() => input.current?.click()} className="mt-1 border border-line-strong bg-transparent px-3 py-2 text-[13px] font-medium text-ink">
        [ Browse Files ]
      </button>
      {picked && (
        <p className="text-xs text-ink-2">
          Selected: <span className="font-medium text-ink">{picked.name}</span> ({formatBytes(picked.size)})
        </p>
      )}
      <input
        ref={input}
        type="file"
        accept={ACCEPT}
        className="hidden"
        aria-label="Choose a file to scan"
        onChange={(e) => {
          handle(e.target.files);
          e.target.value = "";
        }}
      />
    </div>
  );
}
