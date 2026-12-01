import { APP_CONFIG } from "@/config/app-config";

export function BrandMark({ className }: { className?: string }) {
  return <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" role="img" aria-label={APP_CONFIG.fullName} className={className}>
    <image href="/logo.png" width="64" height="64" />
  </svg>;
}
