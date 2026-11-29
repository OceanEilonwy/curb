-- Settings for curb-relay on monokulo-nodo.
return {
  api_version = 1,
  settings = {
    {
      name = "enable_backup",
      type = "bool",
      label = "Encrypted backup storage",
      help = "Persist E2E-encrypted settings backups on disk. Disable to run as a 100% stateless P2P rendezvous relay.",
      default = true,
    },
    {
      name = "max_backup_bytes",
      type = "string",
      label = "Max backup size (bytes)",
      help = "Maximum allowed encrypted backup payload size in bytes (default 1048576 = 1 MiB).",
      default = "1048576",
      validate = function(v)
        return nodo.matches(v, "^[1-9][0-9]{0,8}$"), "must be a positive integer in bytes"
      end,
    },
  },
}
