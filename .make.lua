local make = oslo.make

make.recipe { name = "build", desc = "build gate workspace",
  run = function() sh.cargo("build", "--workspace", "--all-targets") end }
make.alias("b", "build")

make.recipe { name = "run", desc = "start gate serve with server.toml (copy config/server.example.toml first)",
  run = function()
    assert(oslo.run { "test", "-f", "server.toml" }.ok,
      "server.toml is missing; copy config/server.example.toml to server.toml and adjust it")
    sh.cargo("run", "-p", "gate", "--", "serve", "-f", "server.toml")
  end }
make.alias("r", "run")

make.recipe { name = "test", desc = "run unit and integration test suites across workspace",
  run = function() sh.cargo("test", "--workspace", "--all-targets") end }
make.alias("t", "test")

make.recipe { name = "check", desc = "type-check workspace crates",
  run = function() sh.cargo("check", "--workspace", "--all-targets") end }

make.recipe { name = "clippy", desc = "lint workspace with warnings denied",
  run = function() sh.cargo("clippy", "--workspace", "--all-targets", "--", "-Dwarnings") end }

make.recipe { name = "fmt", desc = "format Rust sources",
  run = function() sh.cargo("fmt", "--all") end }

make.recipe { name = "fmt-check", desc = "check Rust formatting",
  run = function() sh.cargo("fmt", "--all", "--", "--check") end }

make.recipe { name = "verify", desc = "all local Rust gates",
  deps = { "fmt-check", "check", "test", "clippy" } }
make.alias("v", "verify")
