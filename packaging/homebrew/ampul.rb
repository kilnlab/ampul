class Ampul < Formula
  desc "Hardware-isolated MicroVM sandboxes stored in a single portable SQLite file"
  homepage "https://github.com/kilnlab/ampul"
  version "0.3.0"
  license any_of: ["Apache-2.0", "MIT"]

  on_macos do
    on_arm do
      url "https://github.com/kilnlab/ampul/releases/download/v#{version}/ampul-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_MACOS_ARM64_SHA256"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/kilnlab/ampul/releases/download/v#{version}/ampul-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_LINUX_X86_64_SHA256"
    end
    on_arm do
      url "https://github.com/kilnlab/ampul/releases/download/v#{version}/ampul-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_WITH_LINUX_ARM64_SHA256"
    end
  end

  depends_on "slp/krun/libkrun" if OS.mac?

  def install
    bin.install "ampul"
    if OS.mac? && File.exist?("entitlements.plist")
      system "/usr/bin/codesign", "--entitlements", "entitlements.plist",
             "--force", "-s", "-", bin/"ampul"
    end
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/ampul --version")
  end
end
