//! Thin binary shim over the `resident_reaper` library.

fn main() {
    #[cfg(feature = "cli")]
    {
        use clap::Parser;
        use resident_reaper::cli;

        let args = cli::Cli::parse();
        cli::init_logging(args.verbose);
        if let Err(e) = cli::run(args) {
            cli::color::error(&e.to_string());
            std::process::exit(1);
        }
    }

    #[cfg(not(feature = "cli"))]
    {
        eprintln!("No mode selected. Build with --features cli or --features gui");
        std::process::exit(1);
    }
}
