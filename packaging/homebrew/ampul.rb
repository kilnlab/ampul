class Ampul < Formula
  desc "Zero-Trust, Branchable MicroVM Sandboxes for AI Agents (zero Docker daemon, zero libkrun)"
  homepage "https://github.com/kilnlab/ampul"
  version "2.0.0-alpha.1"
  license any_of: ["Apache-2.0", "MIT"]

  on_macos do
    on_arm do
      url "https://github.com/kilnlab/ampul/releases/download/v#{version}/ampul-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_ON_RELEASE_AARCH64_APPLE_DARWIN"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/kilnlab/ampul/releases/download/v#{version}/ampul-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_ON_RELEASE_X86_64_LINUX_GNU"
    end

    on_arm do
      url "https://github.com/kilnlab/ampul/releases/download/v#{version}/ampul-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_ON_RELEASE_AARCH64_LINUX_GNU"
    end
  end

  def install
    bin.install "ampul"
    if OS.mac? && File.exist?("entitlements.plist")
      system "/usr/bin/codesign", "--entitlements", "entitlements.plist",
             "--force", "-s", "-", bin/"ampul"
    end
  end

  def caveats
    <<~EOS
      Run `ampul doctor && ampul prepare-assets` once to verify host hypervisor readiness
      and download the pinned Linux guest kernel. No Docker daemon or libkrun required.
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ampul --version")
  end
end
