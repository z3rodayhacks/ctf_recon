tf-kitty-recon

A streamlined multi-terminal reconnaissance launcher for CTFs and authorised security assessments.
Designed for operators who want a rapid, parallel recon workflow using kitty, nmap, rustscan, and ffuf.
Overview

ctf_kitty_recon.py automates the initial reconnaissance phase by spawning three parallel kitty terminals, each dedicated to a specific task:

Terminal A – Port Discovery + Fuzzing Prep

    Runs rustscan (if installed)

    Drops into an interactive helper that guides directory fuzzing with ffuf

    Provides intelligent suggestions when tools or wordlists are missing

Terminal B – Full Port Scan

nmap -p- -T4 -Pn <target>

Terminal C – Service & Version Enumeration

nmap -p- -sV -T4 -Pn <target>

When all terminals exit, the script prints a clean summary of return codes and cleans up temporary files.
Features

    Multi-window parallel recon workflow using kitty

    Automatic detection of:

        nmap

        rustscan

        ffuf

    Integrated interactive fuzzing helper:

        Ask for ports to fuzz

        Handles single ports, ranges, and missing wordlists

        Executes ffuf automatically when available

        Suggests correct ffuf commands when unavailable

    Staggered window launch for a clean workflow

    Temporary helper script automatically generated and self-cleaning

    Zero dependencies outside kitty, nmap, and Python 3

Usage

python3 ctf_kitty_recon.py <target>

Example:

python3 ctf_kitty_recon.py 10.10.11.180

Requirements
Tool	Purpose	Required
kitty	Multi-terminal launcher	Yes
nmap	Port scanning & service enumeration	Yes
rustscan	Rapid port discovery	Optional
ffuf	Directory fuzzing	Optional

The script will still run without rustscan or ffuf — it will simply adjust the workflow accordingly.
Workflow Logic

    Validate environment (kitty, nmap).

    Spawn three kitty terminals:

        A: rustscan → interactive ffuf helper

        B: nmap full scan

        C: nmap service/version scan

    Monitor all launched terminals.

    Wait for their exit.

    Clean up and display a final summary.
