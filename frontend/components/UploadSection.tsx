import { useState, type ChangeEvent, type FormEvent } from 'react';
import { AlertCircle, FileArchive, Upload } from 'lucide-react';
import { uploadApkWithProgress } from '../api';
import type { ApkExtractionOutput } from '../types';
import { ExtractionReportView } from './ExtractionReportView';

interface UploadSectionProps {
  maxApkSizeMb: number;
  onUploadComplete: () => void;
}

export function UploadSection({ maxApkSizeMb, onUploadComplete }: UploadSectionProps) {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [uploadProgress, setUploadProgress] = useState<number>(0);
  const [extractionResult, setExtractionResult] = useState<ApkExtractionOutput | null>(null);

  function handleFileChange(event: ChangeEvent<HTMLInputElement>) {
    setExtractionResult(null);
    setUploadProgress(0);
    const file = event.target.files?.[0] ?? null;
    if (!file) {
      setSelectedFile(null);
      setValidationError(null);
      return;
    }

    if (!file.name.toLowerCase().endsWith('.apk')) {
      setSelectedFile(null);
      setValidationError('Invalid file extension. Only Android .apk package files are accepted.');
      return;
    }

    const maxBytes = maxApkSizeMb * 1024 * 1024;
    if (file.size === 0) {
      setSelectedFile(null);
      setValidationError('The selected file is empty (0 bytes).');
      return;
    }

    if (file.size > maxBytes) {
      setSelectedFile(null);
      setValidationError(`File exceeds the ${maxApkSizeMb} MB upload limit.`);
      return;
    }

    setValidationError(null);
    setSelectedFile(file);
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedFile) {
      setValidationError('Select a valid .apk file before submitting.');
      return;
    }

    setSubmitting(true);
    setValidationError(null);
    setExtractionResult(null);
    setUploadProgress(0);

    try {
      const result = await uploadApkWithProgress(selectedFile, (pct) => {
        setUploadProgress(pct);
      });
      setExtractionResult(result);
      onUploadComplete();
    } catch (err) {
      setValidationError(
        err instanceof Error ? err.message : 'APK upload and extraction failed.',
      );
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="space-y-8">
      <div className="border-b border-slate-800/80 pb-6">
        <h1 className="text-2xl font-semibold tracking-tight text-slate-50 [text-wrap:balance]">
          APK Upload
        </h1>
        <p className="mt-1.5 max-w-2xl text-sm leading-relaxed text-slate-400">
          Upload an Android APK archive for static manifest, DEX bytecode, certificate metadata,
          and resource extraction. Uploaded binaries are never executed on the server.
        </p>
      </div>

      <form
        onSubmit={handleSubmit}
        className="max-w-3xl space-y-6 rounded-xl border border-slate-800/90 bg-[#0F172A] p-6"
      >
        <div>
          <label
            htmlFor="apk-file-input"
            className="flex cursor-pointer flex-col items-center justify-center rounded-lg border border-dashed border-slate-700 bg-[#090E1A]/60 px-6 py-10 text-center transition-colors hover:border-sky-500/70 focus-within:border-sky-400"
          >
            <Upload className="h-8 w-8 text-sky-400" aria-hidden="true" />
            <span className="mt-3 text-sm font-medium text-slate-100">
              Choose an Android APK file
            </span>
            <span className="mt-1 text-xs text-slate-400">
              Accepted format: .apk · Maximum size: {maxApkSizeMb} MB · Never executed on server
            </span>
            <input
              id="apk-file-input"
              name="apk"
              type="file"
              accept=".apk,application/vnd.android.package-archive"
              onChange={handleFileChange}
              className="sr-only"
            />
          </label>
        </div>

        {selectedFile && (
          <div className="flex items-center justify-between gap-4 rounded-lg border border-slate-800 bg-[#090E1A]/80 px-4 py-3">
            <div className="flex items-center gap-3 min-w-0">
              <FileArchive className="h-5 w-5 shrink-0 text-sky-400" aria-hidden="true" />
              <div className="min-w-0">
                <p className="truncate text-sm font-medium text-slate-100">{selectedFile.name}</p>
                <p className="font-mono text-xs text-slate-400 tabular-nums">
                  {(selectedFile.size / 1024).toFixed(1)} KB
                </p>
              </div>
            </div>
            <button
              type="button"
              disabled={submitting}
              onClick={() => {
                setSelectedFile(null);
                setValidationError(null);
                setExtractionResult(null);
                setUploadProgress(0);
              }}
              className="min-h-[36px] rounded-md px-3 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:bg-slate-800 hover:text-slate-100 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              Clear
            </button>
          </div>
        )}

        {submitting && (
          <div className="space-y-2" aria-live="polite">
            <div className="flex items-center justify-between text-xs text-slate-300">
              <span>
                {uploadProgress < 100
                  ? 'Uploading APK archive...'
                  : 'Extracting AndroidManifest.xml and DEX bytecode...'}
              </span>
              <span className="font-mono tabular-nums">{uploadProgress}%</span>
            </div>
            <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
              <div
                className="h-full bg-sky-500 transition-all duration-150"
                style={{ width: `${uploadProgress}%` }}
              />
            </div>
          </div>
        )}

        {validationError && (
          <div
            role="alert"
            className="flex items-start gap-2.5 rounded-lg border border-red-500/30 bg-red-950/20 px-4 py-3 text-sm text-red-200"
          >
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
            <span>{validationError}</span>
          </div>
        )}

        <div className="flex items-center justify-end gap-3 pt-2">
          <button
            type="submit"
            disabled={submitting}
            className="inline-flex min-h-[42px] items-center justify-center rounded-lg bg-sky-600 px-5 py-2.5 text-sm font-medium text-white transition-colors hover:bg-sky-500 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-sky-400 whitespace-nowrap shrink-0"
          >
            {submitting ? 'Extracting APK...' : 'Upload & Extract APK'}
          </button>
        </div>
      </form>

      {extractionResult && (
        <ExtractionReportView
          extraction={extractionResult}
          onAnalysisUpdated={onUploadComplete}
        />
      )}
    </div>
  );
}
