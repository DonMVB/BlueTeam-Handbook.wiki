# ASEP: Auto Start Extensibility Points

BTHb Code:

1. Analysis code - at v 2.09 as of 9/1/26 "asep_analyzer_\*.ps1"
2. Synthetic test generators - written during Aug 2026.  
These are all named "create_test_\*.ps1" with the name hinting at collection level and the ASEP test.
There is a "run_all_synthetic_checks\*.ps1" script as well, which has an *enable / disable* command line swiitch to add all safe synthetic trace data onto a system. 
3. Comparison tool (before/after) - at V1 as of 8/3/2026. "compare_asep_json\*.ps1"

Check it out [here.](https://github.com/DonMVB/BTHbIR/tree/main/ASEP)

# How To (ConOps)

1. You can run the analyzer to get a current state. It runs on three levels, can produce a TXT report, a CSV (still working on that), and a JSON output file. 
2. You can run an analysis today using JSON output, make a variety of changes (like removing your sus-ware), and then run a new analysis with JSON output. Once you have the before after, run the analysis code. 

# Example analysis output from Synthetics
Roy Batty would be proud.

Here is a sample. In this case, the synthetic generator runner was run a few days before, an analysis created at L3, then the synthetic items were removed with the script that runs all of the synthetic checks. Code was all residing in the c:\scripts\ASEP_Analyzer directory for sanity sake.

```
PS C:\scripts\ASEP_Analyzer> .\compare_asep_json_V_01.ps1 -Before  ./ASEP_L3_ALIENNBK_20260901_112839.json -After ./ASEP_L3_ALIENNBK_20260901_113613.json

    ASEP Analyzer  -  Before / After Comparison

    BEFORE : ASEP_L3_ALIENNBK_20260901_112839.json       893 entries
    AFTER  : ASEP_L3_ALIENNBK_20260901_113613.json       880 entries
    DELTA  : -13 entries

  ---- ActiveSetup  (0 new  1 removed  0 changed  7 identical)
    [REMOVED] {ASEP0000-ACTI-4304-8304-ASEPSYNTH0001}  |  StubPath=C:\ASEP_SyntheticCheck\active_setup_l3.exe  RegistryPath=HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components

  ---- BrowserHelperObjects  (0 new  1 removed  0 changed  2 identical)
    [REMOVED] {EEEEEEEE-0002-4302-8302-EEEEEEEEEEEE}  |  Description=Unknown  DLLPath=Unknown  RegistryPath=HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects

  ---- COM  (0 new  2 removed  0 changed  25 identical)
    [REMOVED] {CCCCCCCC-0312-4312-8312-CCCCCCCCCCCC} | HKCU (64-bit) | InprocServer32  |  FriendlyName=ASEP Synthetic Level 3 COM Hijack (safe to delete)  Module=C:\ASEP_SyntheticCheck\hijack_com_l3.dll  ThreadingModel=Apartment  ShadowsHKLM=True  RegistryPath=HKCU\SOFTWARE\Classes\CLSID\{CCCCCCCC-0312-4312-8312-CCCCCCCCCCCC}\InprocServer32
    [REMOVED] {FFFFFFFF-0003-4303-8303-FFFFFFFFFFFF} | HKCU (64-bit) | InprocServer32  |  Module=C:\ASEP_SyntheticCheck\shell_ext_l3.dll  ThreadingModel=Apartment  ShadowsHKLM=False  RegistryPath=HKCU\SOFTWARE\Classes\CLSID\{FFFFFFFF-0003-4303-8303-FFFFFFFFFFFF}\InprocServer32

```