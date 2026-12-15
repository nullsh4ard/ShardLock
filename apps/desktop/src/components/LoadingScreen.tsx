import React from "react";
import { ShardLockLogo } from "./BrandIcons";

interface LoadingScreenProps {
  message?: string;
}

export const LoadingScreen: React.FC<LoadingScreenProps> = ({
  message = "Starting background protection...",
}) => {
  return (
    <div className="flex h-screen w-screen flex-col items-center justify-center bg-[#09090B] px-6 text-center">
      <ShardLockLogo size={76} className="rounded-2xl border border-[#27272A]" />
      <div className="mt-6 h-6 w-6 animate-spin rounded-full border-2 border-[#27272A] border-t-[#10B981]" />
      <div className="mt-4 text-sm font-medium text-zinc-200">ShardLock</div>
      <div className="mt-1 text-xs text-zinc-400">{message}</div>
    </div>
  );
};
