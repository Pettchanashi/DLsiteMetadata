<br />
<div align="center">
  <a href="https://github.com/Mysterken/DLsiteMetadata">
    <img src="documentation/icon.png" alt="Logo" width="256" height="256">
  </a>

<h3 align="center">DLsiteMetadata</h3>

  <p align="center">
    Playnite metadata plugin that fetch from DLsite 
  </p>

[![CodeFactor](https://www.codefactor.io/repository/github/mysterken/dlsitemetadata/badge)](https://www.codefactor.io/repository/github/mysterken/dlsitemetadata)
[![GitHub release (latest by date)](https://img.shields.io/github/v/release/Mysterken/DLsiteMetadata)](https://github.com/Mysterken/DLsiteMetadata/releases/latest)
![Language](https://img.shields.io/github/languages/top/Mysterken/DLsiteMetadata)
[![GitHub](https://img.shields.io/github/license/Mysterken/DLsiteMetadata)](https://github.com/Mysterken/DLsiteMetadata/blob/master/LICENSE)  
![GitHub downloads](https://img.shields.io/github/downloads/Mysterken/DLsiteMetadata/total)
![GitHub stars](https://img.shields.io/github/stars/Mysterken/DLsiteMetadata?style=social)
</div>

### Installation

1. Download and install the latest release from the [releases page](https://github.com/Mysterken/DLsiteMetadata/releases/latest).

## Usage

Supported [fields](https://api.playnite.link/docs/api/Playnite.SDK.Plugins.MetadataField.html):
- Age Rating
- Background Image
- Community Score
- Cover Image
- Description
- Developers
- Features
- Genres
- Icon
- Links
- Name
- Publishers
- Release Date
- Series
- Tags

### Getting metadata directly from the game page

If you can't find the game you're looking for in the search results, you can get the metadata directly from the game page, there are two ways to do so.   


1. Set the game name as either the full URL or the work ID (RJ150726) of the game you want to fetch metadata from.
2. Set a new link to the game with the name `dlsite` and the link's URL or directly the work ID (RJ150726).

#### Example

<img src="documentation/addLinkGuide.jpg" alt="Logo">

In both cases, the plugin will fetch the metadata from the game page and set it to the game.

### Region-locked works (Japan relay)

Some works are hidden by DLsite outside Japan ("You cannot buy this product from the country/region you live in").
For those, the plugin fetches the metadata (and the work's images) through a free Japanese
[VPN Gate](https://www.vpngate.net/) relay:

- It speaks OpenVPN itself, inside the plugin: nothing to install, no admin rights, no network adapter, no change to
  your system's routes. Only the plugin's requests for region-locked works go through the relay; everything else on
  your PC is untouched. It also works with another VPN (Mullvad, …) switched on: the relay connection simply goes
  through it.
- Three relays are tried at once and the first one through which DLsite answers like it does in Japan is used. It
  stays open for a few minutes so a bulk metadata download reuses it, and it is tried first next time.
- The relay list is cached and refreshed in the background when Playnite starts, so fetching never waits on
  vpngate.net.
- When a search finds nothing (DLsite leaves works it hides in your country out of its search), the search is asked
  again through the relay.
- Your HTTPS connection to DLsite is checked end to end against DLsite's real certificate; a relay only sees that you
  talk to DLsite.

Settings → *Region-locked works* turns this off, sets the per-relay timeout, and opens the relay log
(`ExtensionsData\db03c8d9-…\JapanRelay\last-attempt.log`) if a fetch fails.

### Configuration

You can configure the plugin by going to the plugin settings and setting the following values:

| Name                                   | Default value  | Description                                                                  |
|----------------------------------------|----------------|------------------------------------------------------------------------------|
| Game category                          | All categories | What DLsite category should the plugin fetch from                            |
| Page Language                          | English        | The page locale language                                                     |
| Assign DLsite genres to                | Genres         | Which Playnite field should the plugin assign DLsite Genres to               |
| Assign Supported languages to          | None           | Which Playnite field should the plugin assign DLsite Supported languages to  |
| Include AI-generated works in search   | No             | This will include AI-generated works in the search results                   |
| Include Illustrators as Developers     | No             | This will include Illustrators in the Developers field in Playnite           |
| Include Scenario Writers as Developers | No             | This will include Scenario Writers in the Developers field in Playnite       |
| Include Music Creators as Developers   | No             | This will include Music Creators in the Developers field in Playnite         |
| Include Voice Actors as Developers     | No             | This will include Voice Actors in the Developers field in Playnite           |
| Include Product Format as Features     | Yes            | This will include the Product Format in the Features field in Playnite       |
| Include File Format as Features        | No             | This will include the File Format in the Features field in Playnite          |
| Max Search Results                     | 30             | Maximum amount of search results that should appear                          |
| Assign Game Product Format to Genres   | Yes            | This will assign work_type Product Format to the Genres field in Playnite    |
| Fetch works hidden in my country through a Japanese VPN Gate relay | Yes | See *Region-locked works* above |
| When a search finds nothing, search again through the relay | Yes | Finds works DLsite hides from searches in your country |
| Relay connect timeout (seconds)        | 30             | How long one relay may take to connect (three are tried at once)             |

## Development

Metadata comes from the JSON API DLsite's own pages use (`/api/product/{site}/fetchProduct/{id}`), which is already
localized and exposes credits, age rating and series as structured fields. If that call fails, the same data is read
from the payload embedded in the work page. Only the game search still reads a server-rendered page.

The tests run against responses recorded from DLsite, so they work offline:

```
msbuild source/DLsiteMetadata.sln /restore
dotnet vstest tests/DLsiteMetadata.Tests/bin/Debug/DLsiteMetadata.Tests.dll
```

Set `DLSITE_LIVE_TESTS=1` to also run the tests that call the real DLsite (a weekly CI job does this to spot changes
on DLsite's side). Two scripts in `tools/` help maintaining the project:

- `record_fixtures.py` re-records the fixtures in `tests/DLsiteMetadata.Tests/Fixtures`.
- `generate_language_names.py` regenerates `SupportedLanguageNames.cs`, the localized language names the API lacks.

## Roadmap

- [x] Add the possibility to fetch metadata from every category at once
- [x] Fetch a game by its work ID instead of the full URL
- [x] Add tests
- [ ] Automatic .pext packaging at every release

## Acknowledgments

* [erri120's Playnite.Extensions](https://github.com/erri120/Playnite.Extensions)

